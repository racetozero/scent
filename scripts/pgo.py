"""Build scent with profile-guided optimization (PGO).

Builds an instrumented scent, runs it on offline workloads (startup, a capture
of generated loopback traffic, and every report format), merges the profiles,
and builds the release with them. With --packets the capture runs under sudo,
so the profile covers packet parsing, the hot path; without it, scent reads
socket tables and packet code stays cold.

CI calls `--train-only --github-env`; `dist build` then uses the RUSTFLAGS
this writes. Locally: `just pgo-build`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORMATS = ('table', 'markdown', 'csv', 'json', 'ndjson', 'list')


def run(
    command: list[str], environment: dict[str, str], **kwargs: object
) -> subprocess.CompletedProcess[str]:
    print(f'> {" ".join(command)}', flush=True)
    return subprocess.run(command, cwd=ROOT, env=environment, check=True, **kwargs)


def rustc(*arguments: str) -> str:
    return subprocess.run(
        ['rustc', *arguments], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def runs_on(target: str, host: str) -> bool:
    # A musl binary runs on a glibc host of the same architecture.
    return target == host or target == host.replace('-linux-gnu', '-linux-musl')


def cargo(target: str) -> list[str]:
    return ['cargo', 'build', '--locked', '-p', 'scent', '--profile', 'dist', '--target', target]


def binary(directory: Path, target: str) -> Path:
    return directory / target / 'dist' / ('scent.exe' if 'windows' in target else 'scent')


def client_hello(host: str) -> bytes:
    """A TLS 1.2 ClientHello with one cipher suite and the server_name extension."""
    name = host.encode()
    sni = struct.pack('!HBH', len(name) + 3, 0, len(name)) + name
    extensions = struct.pack('!HH', 0, len(sni)) + sni
    body = (
        b'\x03\x03'
        + bytes(32)
        + b'\x00'
        + struct.pack('!HH', 2, 0x1301)
        + b'\x01\x00'
        + struct.pack('!H', len(extensions))
        + extensions
    )
    handshake = b'\x01' + len(body).to_bytes(3, 'big') + body
    return struct.pack('!BHH', 0x16, 0x0301, len(handshake)) + handshake


def dns_query(number: int, host: str) -> bytes:
    question = b''.join(bytes([len(p)]) + p.encode() for p in host.split('.')) + b'\x00'
    return struct.pack('!HHHHHH', number, 0x0100, 1, 0, 0, 0) + question + struct.pack('!HH', 1, 1)


def traffic(rounds: int) -> None:
    """Loopback traffic for scent to capture: HTTP, TLS, refused TCP, DNS over UDP."""
    server = socket.create_server(('127.0.0.1', 0))
    port = server.getsockname()[1]

    def serve() -> None:
        while True:
            connection, _ = server.accept()
            with connection:
                connection.recv(4096)
                connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

    threading.Thread(target=serve, daemon=True).start()
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    held: list[socket.socket] = []
    for number in range(rounds):
        host = f'service-{number % 40}.pgo.example'
        for payload in (
            f'GET /{number} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pgo\r\n\r\n'.encode(),
            client_hello(host),
        ):
            connection = socket.create_connection(('127.0.0.1', port))
            connection.sendall(payload)
            connection.recv(4096)
            held.append(connection)
        if os.name != 'nt':  # Windows retries a refused SYN for about 2 s
            try:
                socket.create_connection(('127.0.0.1', closed_port), timeout=1).close()
            except OSError:
                pass
        udp.sendto(dns_query(number, host), ('127.0.0.1', 53))
        if len(held) >= 50:
            # Open long enough for scent to find their process (it reads socket tables every 50 ms).
            time.sleep(0.2)
            for connection in held:
                connection.close()
            held.clear()


def train(scent: Path, profiles: Path, packets: bool) -> None:
    with tempfile.TemporaryDirectory(prefix='scent-pgo-') as temporary:
        work = Path(temporary)
        environment = os.environ | {
            'LLVM_PROFILE_FILE': str(profiles / 'scent-%p-%m.profraw'),
            # Never the user's cluster: doctor must find no kubeconfig.
            'KUBECONFIG': str(work / 'no-kubeconfig'),
            'HOME': str(work),
            'USERPROFILE': str(work),
            'NO_COLOR': '1',
        }
        for arguments in (
            ['--version'],
            ['--help'],
            ['run', '--help'],
            ['completions', 'zsh'],
            ['skill', '--list'],
            ['skill'],
        ):
            for _ in range(3):
                run([str(scent), *arguments], environment, stdout=subprocess.DEVNULL)
        # doctor exits non-zero when it finds packet capture unavailable.
        subprocess.run([str(scent), 'doctor', '--agent'], env=environment, stdout=subprocess.DEVNULL)

        recording = work / 'capture.ndjson'
        traffic = ['--', sys.executable, str(Path(__file__).resolve()), 'traffic', '--rounds', '300']
        capture = [str(scent), 'run', '--agent', '--loopback', '-d', '60s']
        # sudo resets the environment; pass the profile path on.
        sudo = ['sudo', '-n', 'env', f'LLVM_PROFILE_FILE={environment["LLVM_PROFILE_FILE"]}',
                f'KUBECONFIG={environment["KUBECONFIG"]}']
        # (command, under sudo). Socket tables attribute every held connection,
        # so the last, saved recording has rows to report.
        workloads: list[tuple[list[str], bool]] = [(sudo + capture + traffic, True)] * 2 if packets else []
        workloads.append((capture + ['--save', str(recording)] + traffic, False))
        # Capture and report runs warn instead of failing: a release should not
        # stop over training, and the startup profiles alone still build.
        for command, privileged in workloads:
            try:
                result = run(command, environment, capture_output=True, text=True)
            except subprocess.CalledProcessError as error:
                print(f'::warning::PGO capture workload failed: {error} {error.stderr}', flush=True)
                continue
            try:
                data = json.loads(result.stdout)['data']
                seen = sum(source['packets'] for source in data['meta']['sources'])
            except (ValueError, KeyError) as error:
                print(f'::warning::PGO capture wrote no envelope: {error}', flush=True)
                continue
            print(f'  {data["summary"]["flows"]} flows, {len(data["destinations"])} destinations, {seen} packets', flush=True)
            if privileged and seen == 0:
                print(f'::warning::PGO capture under sudo saw no packets: {data["meta"].get("warnings")}', flush=True)
        for format in FORMATS:
            for _ in range(3):
                try:
                    run([str(scent), 'report', str(recording), '--format', format], environment, stdout=subprocess.DEVNULL)
                except subprocess.CalledProcessError as error:
                    print(f'::warning::PGO report workload failed: {error}', flush=True)


def build(args: argparse.Namespace) -> None:
    host = re.search(r'^host: (\S+)', rustc('-vV'), re.M).group(1)
    target = args.target or host
    if not runs_on(target, host):
        raise RuntimeError(f'cannot train {target} on {host}: the instrumented binary must run here; use a native runner')
    profdata = Path(rustc('--print', 'sysroot').strip()) / 'lib' / 'rustlib' / host / 'bin' / (
        'llvm-profdata.exe' if 'windows' in host else 'llvm-profdata'
    )
    if not profdata.is_file():
        raise RuntimeError(f'{profdata} is missing; run `rustup component add llvm-tools-preview`')

    root = args.target_dir.resolve()
    profiles = root / 'profiles'
    shutil.rmtree(profiles, ignore_errors=True)
    profiles.mkdir(parents=True)
    environment = os.environ | {'CARGO_INCREMENTAL': '0'}
    if target.endswith('-apple-darwin'):
        # Keep C dependencies out of the Rust profile.
        for variable in ('CFLAGS', 'CXXFLAGS'):
            environment[variable] = f'{environment.get(variable, "")} -fno-profile-generate -fno-profile-use'.strip()
    rustflags = environment.get('RUSTFLAGS', '')

    instrumented = root / 'instrumented'
    run(cargo(target), environment | {
        'CARGO_TARGET_DIR': str(instrumented),
        'RUSTFLAGS': f'{rustflags} -Cprofile-generate={profiles}'.strip(),
    })
    train(binary(instrumented, target), profiles, args.packets)

    found = sorted(profiles.glob('*.profraw'))
    raw = [p for p in found if p.stat().st_size > 0]
    if len(raw) < len(found):
        print(f'::warning::{len(found) - len(raw)} of {len(found)} PGO profiles are empty (a process that did not return from main)', flush=True)
    if not raw:
        raise RuntimeError('training left no complete profile: scent must return from main, not exit, abort or die by a signal')
    merged = root / 'scent.profdata'
    run([str(profdata), 'merge', '-o', str(merged), *map(str, raw)], environment)
    summary = run([str(profdata), 'show', '--detailed-summary', '--detailed-summary-cutoffs=950000', str(merged)],
                  environment, capture_output=True, text=True).stdout
    hot = re.search(r'with count >= (\d+) account for 95% of the total counts', summary).group(1)
    optimized = f'{rustflags} -Cprofile-use={merged} -Cllvm-args=--profile-summary-hot-count={hot}'.strip()
    print(f'{len(raw)} profiles merged into {merged}; hot count {hot}', flush=True)

    if args.github_env:
        with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as stream:
            stream.write(f'RUSTFLAGS={optimized}\n')
    if args.train_only:
        return
    output = root / 'optimized'
    run(cargo(target), environment | {'CARGO_TARGET_DIR': str(output), 'RUSTFLAGS': optimized})
    print(f'PGO scent: {binary(output, target)}', flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command')
    load = commands.add_parser('traffic', help='generate the loopback traffic the capture workload records')
    load.add_argument('--rounds', type=int, default=300)
    parser.add_argument('--target', help='target triple that runs on this machine (default: the host)')
    parser.add_argument('--target-dir', type=Path, default=ROOT / 'target' / 'pgo')
    parser.add_argument('--packets', action='store_true', help='train the capture under `sudo -n` with packet capture')
    parser.add_argument('--train-only', action='store_true', help='stop after the profile; skip the optimized build')
    parser.add_argument('--github-env', action='store_true', help='append the optimized RUSTFLAGS to $GITHUB_ENV')
    args = parser.parse_args()
    if args.command == 'traffic':
        traffic(args.rounds)
    else:
        build(args)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'error: {error}', file=sys.stderr)
        raise SystemExit(1) from error
