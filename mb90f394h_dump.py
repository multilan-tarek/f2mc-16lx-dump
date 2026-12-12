#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read MB90F394H flash via UART0 BiROM and save a raw binary dump."""

from __future__ import annotations

import argparse
import hashlib
import math
import sys
import time
from dataclasses import dataclass
from pathlib import Path


RAM_BASE = 0x0990
RAM_LIMIT = 0x2900
DOWNLOAD_LIMIT = 512
FLASH_BASE = 0xF90000
FLASH_LIMIT = 0x1000000
DEFAULT_BAUD = 4800
DEFAULT_CRYSTAL = 5.0
CRYSTAL_BAUD = {4.0: 4800, 5.0: 4800, 8.0: 9600}
DEFAULT_MAGIC_TIMEOUT = 10.0
UODR0 = 0x22
USR0 = 0x21
TDRE_BIT = 4
FMCS = 0xAE
MAGIC = b"F394DMP\x01"
DONE = b"DONE"

# Protocol/map: Fujitsu MCU-AN-390027-E-V28, sections 1, 2 and 3.1.
# https://datasheet.datasheetarchive.com/originals/library/Datasheets-SW10/DSASW00186445.pdf
# CPU/UART0/flash: MB90390 hardware manual CM44-10122-2E, chapters 19 and 28.
# https://datasheet.datasheetarchive.com/originals/library/Datasheets-XX1/DSAXX0012414.pdf
# Async UART0 pins: Fujitsu Programmer V01L13 specifications, table 4(2).
# https://media.ret.hu/datasheet/mb90f457.pdf
# Also confirmed by Infineon AN206318, UART0 for MB90F394H.
# Some later programmer-manual tables list SIN4/SOT4; those are the synchronous
# programming pins in the hardware manual, not the UART0 used by this script.
# 4/5/8 MHz bootstrap rates 4800/4800/9600 match the manufacturer's CHIPDEF.INI
# profile [MB90F394H], also archived in paurinn/kuji16 (chipdef16.ini).
# Instruction encoding independently checked with MAME's F2MC-16 disassembler.


@dataclass(frozen=True)
class FlashRange:
    start: int
    size: int

    @property
    def end(self) -> int:
        return self.start + self.size - 1


@dataclass(frozen=True)
class FlashLayout:
    ranges: tuple[FlashRange, ...]

    @property
    def size(self) -> int:
        return sum(region.size for region in self.ranges)

    @property
    def offsets(self) -> tuple[tuple[int, FlashRange], ...]:
        offset = 0
        result = []
        for region in self.ranges:
            result.append((offset, region))
            offset += region.size
        return tuple(result)

    def address_for_offset(self, offset: int) -> int:
        if offset >= self.size:
            return self.ranges[-1].end
        for file_offset, region in reversed(self.offsets):
            if offset >= file_offset:
                return region.start + offset - file_offset
        return self.ranges[0].start


# MB90F394H has two populated 192 KiB blocks. Bank FC is unimplemented.
# Split at bank boundaries because RW0 and RW1 are 16-bit registers.
FLASH_BLOCKS = ((0xF90000, 0xFC0000), (0xFD0000, FLASH_LIMIT))
DEFAULT_LAYOUT = FlashLayout(tuple(
    FlashRange(bank << 16, 0x10000) for bank in (0xF9, 0xFA, 0xFB, 0xFD, 0xFE, 0xFF)
))
LOADER_FILENAME = "mb90f394h_loader.bin"


def parse_integer(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("use decimal or a 0x-prefixed hexadecimal number") from None


def positive_integer(value: str) -> int:
    number = parse_integer(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def positive_seconds(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def validate_flash_range(region: FlashRange) -> None:
    if not (region.size > 0 and any(
            low <= region.start <= region.end < high for low, high in FLASH_BLOCKS)):
        raise ValueError("range must lie in 0xF90000..0xFBFFFF or 0xFD0000..0xFFFFFF; bank FC is absent")


def parse_flash_range(value: str) -> FlashRange:
    parts = value.split(":")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError("expected START:SIZE, e.g. 0xFFC000:0x4000")
    region = FlashRange(*map(parse_integer, parts))
    try:
        validate_flash_range(region)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
    return region


def make_layout(requested: list[FlashRange] | None) -> FlashLayout:
    if not requested:
        return DEFAULT_LAYOUT
    for region in requested:
        validate_flash_range(region)
    ordered = sorted(requested, key=lambda region: region.start)
    if any(left.end >= right.start for left, right in zip(ordered, ordered[1:])):
        raise ValueError("flash ranges must not overlap")
    split = []
    for region in requested:
        start, remaining = region.start, region.size
        while remaining:
            size = min(remaining, 0x10000 - (start & 0xFFFF))
            split.append(FlashRange(start, size))
            start += size
            remaining -= size
    return FlashLayout(tuple(split))


class AsmError(RuntimeError):
    pass


@dataclass
class Builder:
    base: int

    def __post_init__(self) -> None:
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str, str]] = []
        self.lines: list[str] = []

    @property
    def pc(self) -> int:
        return self.base + len(self.buf)

    def label(self, name: str) -> None:
        if name in self.labels:
            raise AsmError(f"duplicate label {name}")
        self.labels[name] = self.pc
        self.lines.append(name + ":")

    def emit(self, *values: int, text: str) -> None:
        self.buf.extend(values)
        self.lines.append("        " + text)

    def relative(self, prefix: tuple[int, ...], target: str, text: str) -> None:
        self.emit(*prefix, 0, text=text)
        self.fixups.append((len(self.buf) - 1, target, "relative"))

    def jump(self, target: str) -> None:
        self.emit(0x62, 0, 0, text=f"JMP {target}")
        self.fixups.append((len(self.buf) - 2, target, "absolute"))

    def patch(self) -> None:
        for offset, target, kind in self.fixups:
            if target not in self.labels:
                raise AsmError(f"missing label {target}")
            if kind == "relative":
                distance = self.labels[target] - (self.base + offset + 1)
                if not -128 <= distance <= 127:
                    raise AsmError(f"branch out of range to {target}")
                self.buf[offset] = distance & 0xFF
            else:
                self.buf[offset:offset + 2] = self.labels[target].to_bytes(2, "little")

    def mov_a_imm8(self, value: int) -> None:
        self.emit(0x42, value, text=f"MOV A, #0x{value:02X}")

    def mov_rw_imm16(self, reg: int, value: int) -> None:
        self.emit(0xA8 + reg, value & 0xFF, value >> 8,
                  text=f"MOVW RW{reg}, #0x{value:04X}")

    def source(self) -> str:
        header = [
            "; MB90F394H BiROM RAM loader. Generated by mb90f394h_dump.py.",
            "; This is a reference assembly listing; Python emits the machine code.",
            "; UART0 is inherited from BiROM. No flash program/erase commands.",
            "; RP=0: RW0 pointer, RW1 count, RW2 sum16, R6 passes, R7 byte.",
            "; Flash banks F9/FA/FB/FD/FE/FF; FC is absent.",
            "; Read ordinary banks with FMCS=0, bank FF via FE with FMCS=8.",
            "; Flash WE remains zero. No stack or interrupts are used.",
            "", f"        org 0x{self.base:04X}", "",
        ]
        return "\n".join(header + self.lines) + "\n"


def tx_wait(b: Builder, name: str) -> None:
    b.label(name)
    b.relative((0x6C, 0x80 | TDRE_BIT, USR0), name, f"BBC I:0x{USR0:02X}:{TDRE_BIT}, {name}")


def send_a(b: Builder, name: str, wait: bool = True) -> None:
    if wait:
        tx_wait(b, name)
    b.emit(0x51, UODR0, text=f"MOV I:0x{UODR0:02X}, A")


def send_bytes(b: Builder, data: bytes, prefix: str) -> None:
    for i, value in enumerate(data):
        b.mov_a_imm8(value)
        send_a(b, f"{prefix}_wait_{i}")


def idle_forever(b: Builder) -> None:
    b.label("idle")
    b.relative((0x60,), "idle", "BRA idle")


def dump_range(b: Builder, region: FlashRange, index: int) -> None:
    bank = region.start >> 16
    # Bank FE must be read with remapping disabled, before selecting FF's alias.
    # Reset FMCS for every region/pass so custom range order remains safe.
    alias = bank == 0xFF
    b.emit(0x54, FMCS, 0x08 if alias else 0x00,
           text=f"MOV I:0x{FMCS:02X}, #0x{8 if alias else 0:02X} ; WE=0")
    b.mov_a_imm8(0xFE if alias else bank)
    b.emit(0x6F, 0x10, text="MOV DTB, A")
    b.mov_rw_imm16(0, region.start & 0xFFFF)
    b.mov_rw_imm16(1, region.size & 0xFFFF)  # 0 represents a complete 64 KiB bank
    if index == 0:
        b.mov_rw_imm16(2, 0)
    loop = f"dump_{index}"
    b.label(loop)
    b.emit(0x72, 0x8C, text="MOV A, @RW0+ ; byte from selected flash bank")
    b.emit(0x97, text="MOV R7, A")
    b.emit(0x76, 0x02, text="ADDW A, RW2")
    b.emit(0x9A, text="MOVW RW2, A")
    b.emit(0x87, text="MOV A, R7")
    send_a(b, f"{loop}_tx_wait")
    b.emit(0x73, 0x61, text="DECW RW1")
    b.relative((0xF1,), loop, f"BNZ {loop}")


def assemble_loader(
    mode: str = "dump", layout: FlashLayout = DEFAULT_LAYOUT, passes: int = 2,
) -> Builder:
    if mode not in ("dump", "magic", "bigmagic", "ping"):
        raise ValueError(f"unknown loader mode: {mode}")
    if passes not in (1, 2, 3):
        raise ValueError("passes must be 1, 2 or 3")
    if not layout.ranges:
        raise ValueError("flash layout must not be empty")
    layout = make_layout(list(layout.ranges))
    b = Builder(RAM_BASE)
    b.emit(0x24, 0xBF, text="AND CCR, #0xBF ; disable interrupts")
    b.emit(0x1A, 0x07, text="MOV ILM, #7")
    b.emit(0x0A, 0x00, text="MOV RP, #0")
    if mode == "ping":
        b.mov_a_imm8(ord("K"))
        send_a(b, "ping", wait=False)
        idle_forever(b)
    elif mode in ("magic", "bigmagic"):
        send_bytes(b, MAGIC, "header")
        idle_forever(b)
        if mode == "bigmagic":
            target_size = len(build_loader("dump", layout, passes))
            while len(b.buf) < target_size:
                b.emit(0x00, text="NOP ; upload-size padding after idle loop")
    else:
        b.emit(0xA6, passes, text=f"MOV R6, #{passes}")
        b.label("pass_start")
        send_bytes(b, MAGIC, "header")
        for i, region in enumerate(layout.ranges):
            dump_range(b, region, i)
        b.emit(0x8A, text="MOVW A, RW2")
        send_a(b, "sum_low_wait")
        b.emit(0x16, text="SWAP A")
        send_a(b, "sum_high_wait")
        send_bytes(b, DONE, "done")
        b.emit(0x72, 0x66, text="DEC R6")
        b.relative((0xF0,), "idle", "BZ idle")
        b.jump("pass_start")
        idle_forever(b)
    b.patch()
    if len(b.buf) > DOWNLOAD_LIMIT or b.pc > RAM_LIMIT:
        raise AsmError(f"loader too large: {len(b.buf)} bytes, max {DOWNLOAD_LIMIT}; request fewer ranges")
    return b


def build_loader(
    mode: str = "dump", layout: FlashLayout = DEFAULT_LAYOUT, passes: int = 2,
) -> bytes:
    return bytes(assemble_loader(mode, layout, passes).buf)


def build_artifacts(
    out_dir: Path | None, mode: str = "dump", layout: FlashLayout = DEFAULT_LAYOUT,
    passes: int = 2,
) -> bytes:
    loader = build_loader(mode, layout, passes)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / LOADER_FILENAME).write_bytes(loader)
    return loader


def hexdump(data: bytes) -> str:
    return " ".join(f"{value:02X}" for value in data)


def format_eta(seconds: float) -> str:
    if seconds < 0 or not math.isfinite(seconds):
        return "--:--"
    minutes, sec = divmod(int(seconds + 0.5), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours:d}:{minutes:02d}:{sec:02d}"
    return f"{minutes:02d}:{sec:02d}"


def format_rate(rate: float) -> str:
    return f"{rate / 1024:.1f} KiB/s" if rate >= 1024 else f"{rate:.0f} B/s"


def print_dump_progress(
    done: int, started: float, layout: FlashLayout, pass_number: int, passes: int,
    final: bool = False,
) -> None:
    elapsed = max(time.monotonic() - started, 0.001)
    rate = done / elapsed
    remaining = layout.size - done
    eta = remaining / rate if rate > 0 else float("inf")
    address = layout.address_for_offset(done)
    print(
        f"\rDump {pass_number}/{passes}: {done:6d}/{layout.size} bytes "
        f"({done * 100.0 / layout.size:5.1f}%) next={address:06X} "
        f"rate={format_rate(rate)} eta={format_eta(eta)}",
        end="\n" if final else "", flush=True,
    )


def open_serial(port: str, baud: int, dtr: bool, rts: bool, timeout: float):
    try:
        import serial
    except ImportError as exc:
        raise RuntimeError("pyserial is missing: python3 -m pip install pyserial") from exc
    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.bytesize = serial.EIGHTBITS
    ser.parity = serial.PARITY_NONE
    ser.stopbits = serial.STOPBITS_ONE
    ser.timeout = ser.write_timeout = timeout
    ser.xonxoff = ser.rtscts = ser.dsrdtr = False
    ser.dtr, ser.rts = dtr, rts
    ser.open()
    ser.reset_input_buffer()
    ser.reset_output_buffer()
    return ser


def read_chunk(ser, length: int, timeout: float) -> bytes:
    original_timeout = ser.timeout
    timeout = max(timeout, 0.0)
    if original_timeout is not None and original_timeout <= timeout:
        return ser.read(length)
    ser.timeout = timeout
    try:
        return ser.read(length)
    finally:
        ser.timeout = original_timeout


def read_exact(ser, length: int, timeout: float, label: str) -> bytes:
    deadline = time.monotonic() + timeout
    out = bytearray()
    while len(out) < length:
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError(f"timeout while reading {label}: {len(out)}/{length} bytes")
        chunk = read_chunk(ser, length - len(out), remaining_time)
        if chunk:
            out.extend(chunk)
    return bytes(out)


def write_exact(ser, data: bytes) -> None:
    count = ser.write(data)
    if count != len(data):
        raise RuntimeError(f"short serial write: {count}/{len(data)} bytes")
    ser.flush()


def download_packet(loader: bytes) -> bytes:
    if not 1 <= len(loader) <= DOWNLOAD_LIMIT or RAM_BASE + len(loader) > RAM_LIMIT:
        raise AsmError("invalid loader size")
    packet = b"\x00" + RAM_BASE.to_bytes(2, "big") + len(loader).to_bytes(2, "big") + loader
    return packet + bytes((sum(packet) & 0xFF,))


def upload_loader(ser, loader: bytes, timeout: float) -> None:
    print(f"RAM loader upload: sending {len(loader)} bytes...", flush=True)
    write_exact(ser, download_packet(loader))
    print(f"RAM loader upload: {len(loader)}/{len(loader)} bytes sent; waiting for ACK 01...",
          flush=True)
    ack = read_exact(ser, 1, timeout, "RAM download acknowledge")
    if ack != b"\x01":
        raise RuntimeError(f"expected download ACK 01, got {ack.hex()}")
    print("RAM download ACK 01 received.")
    write_exact(ser, b"\x40\x00\x00\x00\x00")


def read_magic(ser, timeout: float, trace_path: Path | None = None) -> bytes:
    deadline = time.monotonic() + timeout
    out = bytearray()
    try:
        while len(out) < len(MAGIC):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"timeout while reading loader magic: {len(out)}/{len(MAGIC)}, "
                    f"received={out.hex(' ') or '<none>'}"
                )
            chunk = read_chunk(ser, len(MAGIC) - len(out), remaining)
            if chunk:
                out.extend(chunk)
                print(f"\rMagic: {len(out)}/{len(MAGIC)} bytes, tail={out[-8:].hex(' ')}",
                      end="", flush=True)
    finally:
        if trace_path is not None:
            trace_path.parent.mkdir(parents=True, exist_ok=True)
            with trace_path.open("xb") as trace:
                trace.write(out)
        print()
    return bytes(out)


def read_dump_pass(
    ser, args: argparse.Namespace, output, reference: bytearray,
    pass_number: int, layout: FlashLayout,
) -> None:
    started = time.monotonic()
    done = 0
    checksum = 0
    last_progress = 0.0
    last_reported = 0
    print_dump_progress(0, started, layout, pass_number, args.passes)
    while done < layout.size:
        chunk = ser.read(min(args.chunk_size, layout.size - done))
        if not chunk:
            address = layout.address_for_offset(done)
            raise TimeoutError(
                f"timeout while dumping flash at 0x{address:06X}: "
                f"{done}/{layout.size} bytes in pass {pass_number}/{args.passes}"
            )
        if pass_number == 1:
            output.write(chunk)
            output.flush()
            reference.extend(chunk)
        elif reference[done:done + len(chunk)] != chunk:
            offset = next(i for i, value in enumerate(chunk) if reference[done + i] != value)
            address = layout.address_for_offset(done + offset)
            raise RuntimeError(f"flash reads differ at 0x{address:06X} (file offset 0x{done + offset:X})")
        checksum = (checksum + sum(chunk)) & 0xFFFF
        done += len(chunk)
        now = time.monotonic()
        if (done == layout.size or done - last_reported >= args.progress_bytes
                or now - last_progress >= args.progress_interval):
            print_dump_progress(done, started, layout, pass_number, args.passes, done == layout.size)
            last_progress, last_reported = now, done
    received_sum = int.from_bytes(read_exact(ser, 2, args.timeout, "sum16"), "little")
    if checksum != received_sum:
        raise RuntimeError(f"sum16 mismatch in pass {pass_number}: host {checksum:04X}, MCU {received_sum:04X}")
    trailer = read_exact(ser, len(DONE), args.timeout, "loader trailer")
    if trailer != DONE:
        raise RuntimeError(f"bad loader trailer: {trailer!r}")


def run_dump(args: argparse.Namespace, loader: bytes, layout: FlashLayout) -> None:
    print(f"Port: {args.port} @ {args.baud} 8N1")
    print(f"Crystal: {args.crystal:g} MHz; bootstrap and loader use the same baud rate.")
    print(f"RAM loader: {len(loader)} bytes at 0x{RAM_BASE:04X}")
    with open_serial(args.port, args.baud, args.dtr, args.rts, args.timeout) as ser:
        if not args.no_prompt:
            p00 = "H" if args.crystal == 5 else "L"
            print(f"Mode: MD2=H, MD1=H, MD0=L, P00={p00}, P01=L.")
            print("FTDI TXD -> P36/SIN0 (pin 7); RXD <- P34/SOT0 (pin 5), QFP-120.")
            input("Reset into BiROM, then press Enter... ")
        ser.reset_input_buffer()
        ser.reset_output_buffer()
        # MB90F39x does not implement the 18->11 check. Start with a valid RAM
        # download; --probe runs the small RAM ping instead of sending 0x18.
        if args.probe:
            print("Probe: MB90F39x has no 18->11 check; uploading a RAM-only ping.")
        upload_loader(ser, loader, args.ack_timeout if args.probe else args.download_timeout)
        if args.probe or args.mode == "ping":
            ping = read_exact(ser, 1, args.magic_timeout, "loader ping")
            if ping != b"K":
                raise RuntimeError(f"bad loader ping: {ping!r}")
            print("Success: ping OK, RAM loader starts and can transmit on UART0.")
            return
        magic = read_magic(ser, args.magic_timeout, args.rx_trace)
        if magic != MAGIC:
            raise RuntimeError(f"bad loader magic: {magic!r}")
        if args.mode in ("magic", "bigmagic"):
            print("Success: magic OK, RAM loader starts and UART wait works.")
            return
        print("Dump started:")
        for offset, region in layout.offsets:
            print(f"  +0x{offset:05X}: 0x{region.start:06X}-0x{region.end:06X}")
        print(f"Passes: {args.passes}, estimated payload time: {format_eta(layout.size * 10 / args.baud * args.passes)}")
        reference = bytearray()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        with args.output.open("wb" if args.overwrite else "xb") as output:
            for pass_number in range(1, args.passes + 1):
                if pass_number > 1:
                    magic = read_magic(ser, args.magic_timeout)
                    if magic != MAGIC:
                        raise RuntimeError(f"bad loader magic in pass {pass_number}: {magic!r}")
                read_dump_pass(ser, args, output, reference, pass_number, layout)
    elapsed = max(time.monotonic() - started, 0.001)
    print(f"Success: dump written to {args.output} ({layout.size} bytes, {args.passes} checked passes, {elapsed:.1f} s)")
    print(f"SHA-256: {hashlib.sha256(reference).hexdigest()}")
    if len(set(reference)) == 1 and reference[0] in (0x00, 0xFF):
        print("Warning: constant 00/FF data; verify content and physical flash mapping.")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  %(prog)s -p /dev/ttyUSB0 --crystal 5 -o flash.bin
  %(prog)s -p COM3 -b 4800 -o flash.bin
  %(prog)s -p /dev/ttyUSB0 --range 0xFFC000:0x4000 -o top.bin
  %(prog)s -p /dev/ttyUSB0 --range 0xFFFF00:0x100 --range 0xFF0000:0x100
  %(prog)s -p /dev/ttyUSB0 --probe
  %(prog)s -p /dev/ttyUSB0 --mode ping
  %(prog)s --build-only --artifacts build

START:SIZE accepts decimal or 0x-prefixed hex CPU addresses and byte counts.
Valid flash: 0xF90000..0xFBFFFF and 0xFD0000..0xFFFFFF (bank FC absent). Repeat --range to concatenate regions.
This loader targets MB90F394H; other F2MC-16LX derivatives are not implied.
BiROM profiles: 4 MHz -> 4800 baud; 5 MHz -> 4800 baud; 8 MHz -> 9600 baud.
--crystal defaults to 5 MHz and selects the host baud unless -b overrides it.
The loader inherits UART0/clock settings from BiROM; -b does not reprogram the MCU.
--probe uploads and executes a small RAM ping; MB90F39x has no 18->11 check.
FTDI TXD -> P36/SIN0 (pin 7); FTDI RXD <- P34/SOT0 (pin 5); common GND.
MCU supply is 5 V. Check FTDI signal levels/input tolerance before connection;
an adapter's 5 V power pin does not imply 5 V UART signals. No RS-232 levels.
At 5 V MCU supply, SIN0 needs at least 4 V for a guaranteed HIGH; 3.3 V TX is not guaranteed.
Leave DTR/RTS disconnected unless intentionally using the --dtr/--rts options.
Set MD2=H, MD1=H, MD0=L; P01=L; P00=H at 5 MHz, P00=L at 4/8 MHz.
Release external /RST after setting these pins. Pin numbers refer to QFP-120.
Default file offsets: F90000..FBFFFF -> 0x00000; FD0000..FFFFFF -> 0x30000. Reset after every invocation.
After completion restore the normal mode pins and reset externally again.
Two reads are compared by default; each pass also has a sum16 (not a CRC).
Interrupted or failed dumps remain in the output file for inspection.
No flash program/erase operations or protection bypass are implemented.
""",
    )
    parser.add_argument("-p", "--port", help="serial port, e.g. /dev/ttyUSB0 or COM3; required for UART")
    parser.add_argument("--crystal", type=float,
                        choices=tuple(CRYSTAL_BAUD), default=DEFAULT_CRYSTAL,
                        help="crystal in MHz (default: %(default)s); determines default baud and mode pins")
    parser.add_argument("-b", "--baud", type=positive_integer,
                        help="override UART baud, 8N1 (default: 4800 at 4/5 MHz, 9600 at 8 MHz)")
    parser.add_argument("-o", "--output", type=Path, default=Path("mb90f394h_flash.bin"),
                        help="raw dump file (default: %(default)s)")
    parser.add_argument("--range", dest="ranges", action="append", type=parse_flash_range,
                        metavar="START:SIZE", help="flash region; repeatable (default: all 384 KiB)")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing dump file")
    parser.add_argument("--passes", type=int, choices=(1, 2, 3), default=2,
                        help="read passes to compare (default: %(default)s)")
    parser.add_argument("--artifacts", type=Path,
                        help="also save mb90f394h_loader.bin here (default: build only with --build-only)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--build-only", action="store_true", help="generate loader without opening UART")
    action.add_argument("--probe", action="store_true", help="upload and run a RAM ping; no flash is read (18->11 is unsupported)")
    action.add_argument("--list-ports", action="store_true", help="list serial ports without opening one")
    parser.add_argument("--mode", choices=("dump", "magic", "bigmagic", "ping"), default="dump",
                        help="diagnostic payload: ping sends K, magic sends banner, bigmagic pads to dump size")
    parser.add_argument("--no-prompt", action="store_true", help="do not stop for manual reset")
    parser.add_argument("--dtr", action="store_true", help="assert serial DTR while port is open")
    parser.add_argument("--rts", action="store_true", help="assert serial RTS while port is open")
    parser.add_argument("--timeout", type=positive_seconds, default=1.0,
                        help="UART read/write timeout in seconds (default: %(default)s)")
    parser.add_argument("--ack-timeout", type=positive_seconds, default=2.0,
                        help="RAM download ACK timeout for --probe in seconds (default: %(default)s)")
    parser.add_argument("--download-timeout", type=positive_seconds, default=2.0,
                        help="RAM download acknowledge timeout in seconds (default: %(default)s)")
    parser.add_argument("--chunk-size", type=positive_integer, default=4096,
                        help="maximum dump read size in bytes (default: %(default)s)")
    parser.add_argument("--magic-timeout", type=positive_seconds, default=DEFAULT_MAGIC_TIMEOUT,
                        help="seconds to wait for the loader banner (default: %(default)s)")
    parser.add_argument("--rx-trace", type=Path, help="write bytes received while waiting for Magic to this file")
    parser.add_argument("--progress-interval", type=positive_seconds, default=1.0,
                        help="seconds between dump progress updates (default: %(default)s)")
    parser.add_argument("--progress-bytes", type=positive_integer, default=4096,
                        help="minimum received bytes between dump progress updates (default: %(default)s)")
    args = parser.parse_args(argv)
    if args.baud is None:
        args.baud = CRYSTAL_BAUD[args.crystal]
    if not (args.build_only or args.list_ports) and not args.port:
        parser.error("--port is required unless --build-only or --list-ports is used")
    if args.build_only and args.artifacts is None:
        args.artifacts = Path("build")
    if (args.probe or args.list_ports) and (args.mode != "dump" or args.artifacts or args.rx_trace):
        parser.error("--probe/--list-ports cannot be combined with --mode, --artifacts or --rx-trace")
    if args.rx_trace and (args.build_only or args.mode == "ping"):
        parser.error("--rx-trace requires a UART operation that receives Magic")
    try:
        args.layout = make_layout(args.ranges)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def validate_output_paths(args: argparse.Namespace) -> None:
    outputs = []
    if not (args.build_only or args.probe or args.list_ports) and args.mode == "dump":
        if args.output.exists() and not args.overwrite:
            raise FileExistsError(f"{args.output} already exists; choose another --output or use --overwrite")
        if args.output.exists() and not args.output.is_file():
            raise ValueError(f"output is not a regular file: {args.output}")
        outputs.append(args.output)
    if args.rx_trace is not None:
        if args.rx_trace.exists():
            raise FileExistsError(f"RX trace file already exists: {args.rx_trace}")
        outputs.append(args.rx_trace)
    if args.artifacts is not None:
        outputs.append(args.artifacts / LOADER_FILENAME)
    resolved = [path.resolve() for path in outputs]
    if len(set(resolved)) != len(resolved):
        raise ValueError("dump, RX trace and loader artifact paths must be different")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.list_ports:
            from serial.tools import list_ports
            for port in list_ports.comports():
                print(f"{port.device}\t{port.description}")
            return 0
        validate_output_paths(args)
        loader = build_artifacts(args.artifacts, "ping" if args.probe else args.mode, args.layout, args.passes)
        if args.build_only:
            print(f"RAM loader: {len(loader)} bytes at 0x{RAM_BASE:04X}")
            print(hexdump(loader))
            print(f"Artifacts: {args.artifacts}")
            return 0
        run_dump(args, loader, args.layout)
        return 0
    except KeyboardInterrupt:
        print("\nAborted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
