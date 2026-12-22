"""CryptoCore CLI: cumulative implementation through Sprint 5."""
import argparse
import os
import sys
import tempfile
from contextlib import contextmanager
from hmac import compare_digest
from pathlib import Path
from . import __version__
from .modes.classic import MODES, transform_stream
from .csprng import generate_random_bytes
from .hash import HASHES
from .mac.hmac import HMACSHA256

def _hex(value: str, label: str, required_bytes: int | None = None) -> bytes:
    if len(value) % 2:
        raise ValueError(f"{label} must contain an even number of hexadecimal characters")
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label} must contain hexadecimal characters only") from exc
    if required_bytes is not None and len(result) != required_bytes:
        raise ValueError(f"{label} must be exactly {required_bytes} bytes ({required_bytes*2} hex characters)")
    return result

def _positive_int(value: str) -> int:
    try:
        count = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected an integer") from exc
    if count < 1:
        raise argparse.ArgumentTypeError("Expected an integer greater than zero")
    return count

def _avoid_input_overwrite(source: str, target: str) -> None:
    if Path(source).resolve() == Path(target).resolve():
        raise ValueError("Input and output paths must be different")


@contextmanager

def _atomic_output(path: str):
    """Write into a private temporary file, replacing the destination only on success."""
    parent = Path(path).resolve().parent
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w+b", dir=parent,
                                         prefix=".cryptocore-",delete=False) as outf:
            temporary = outf.name
            yield outf
            outf.flush()
            os.fsync(outf.fileno())
        os.replace(temporary,path)
        temporary = None
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

def _warn_weak(key: bytes) -> None:
    if key == b"\x00"*16 or key == bytes(range(16)) or key == b"\xff"*16:
        print("[WARNING] Demonstration/weak AES key detected; do not use in production",file=sys.stderr)

def _encrypt_parser() -> argparse.ArgumentParser:
    parser=argparse.ArgumentParser(prog="cryptocore",description="AES-128 educational file crypto")
    parser.add_argument("--version",action="version",version=__version__)
    parser.add_argument("--algorithm",required=True,choices=["aes"])
    parser.add_argument("--mode",required=True,choices=list(MODES))
    flags=parser.add_mutually_exclusive_group(required=True)
    flags.add_argument("--encrypt",action="store_true")
    flags.add_argument("--decrypt",action="store_true")
    parser.add_argument("--key",required=False,help="AES-128 key as 32 HEX characters")
    parser.add_argument("--input",required=True)
    parser.add_argument("--output",required=True)
    parser.add_argument("--iv",help="16-byte IV as HEX (decryption only)")
    return parser

def _digest_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cryptocore dgst",description="SHA-256/SHA3-256 and HMAC-SHA256")
    parser.add_argument("--algorithm",required=True,choices=list(HASHES))
    parser.add_argument("--input",required=True,help="Binary input file or '-' for stdin")
    parser.add_argument("--output",help="Write digest line to a file instead of stdout")
    parser.add_argument("--hmac",action="store_true",help="Compute HMAC-SHA256 with a hex key")
    parser.add_argument("--key",help="Arbitrary-size HMAC key in hexadecimal")
    parser.add_argument("--verify",help="Compare digest to first hex token in this file")
    return parser

def _encryption_command(argv: list[str]) -> int:
    p=_encrypt_parser(); args=p.parse_args(argv)
    key=_hex(args.key,"AES key",16) if args.key else None
    if args.decrypt and key is None: p.error("--key is required for decryption")
    if args.encrypt and key is None:
        key=generate_random_bytes(16)
        print(f"[INFO] Generated random key: {key.hex()}",flush=True)
    else:
        _warn_weak(key)
    if args.encrypt and args.iv is not None: p.error("--iv is not allowed during encryption")
    if args.mode=="ecb" and args.iv is not None: p.error("ECB does not use IV")
    if Path(args.input).resolve()==Path(args.output).resolve():
        raise ValueError("Input and output paths must be different")
    with open(args.input,"rb") as fin:
        if args.mode=="ecb":
            iv=None
        elif args.encrypt:
            iv=generate_random_bytes(16)
        elif args.iv is not None:
            iv=_hex(args.iv,"IV",16)
        else:
            iv=fin.read(16)
            if len(iv)!=16: raise ValueError("Input file is shorter than its 16-byte IV")
        with _atomic_output(args.output) as fout:
            if args.encrypt and iv is not None: fout.write(iv)
            transform_stream(fin,fout,args.mode,key,iv,decrypt=args.decrypt)
    print(f"[SUCCESS] {'Encryption' if args.encrypt else 'Decryption'} completed: {args.output}",file=sys.stderr)
    return 0

def _read_expected_digest(filename: str, size: int) -> bytes:
    text = Path(filename).read_text(encoding="utf-8")
    tokens = text.split()
    if not tokens:
        raise ValueError("Expected hash/HMAC file is empty")
    return _hex(tokens[0],"Expected digest",size)

def _digest_command(argv: list[str]) -> int:
    p = _digest_parser()
    args = p.parse_args(argv)
    if args.hmac:
        if args.algorithm != "sha256":
            p.error("This project supports HMAC with SHA-256 only")
        if args.key is None:
            p.error("--hmac requires --key")
        obj = HMACSHA256(_hex(args.key,"HMAC key"))
    else:
        if args.key is not None:
            p.error("--key requires --hmac")
        obj = HASHES[args.algorithm]()
    if args.verify and args.output:
        p.error("--verify cannot be combined with --output")
    if args.input == "-":
        fin = sys.stdin.buffer
    else:
        fin = open(args.input,"rb")
    try:
        while True:
            data = fin.read(65536)
            if not data: break
            obj.update(data)
    finally:
        if args.input != "-": fin.close()
    digest = obj.digest()
    if args.verify:
        expected = _read_expected_digest(args.verify,len(digest))
        if not compare_digest(digest,expected):
            raise ValueError("HMAC/digest verification failed: file modified or wrong key")
        print("[OK] HMAC verification successful" if args.hmac else "[OK] Digest verification successful")
    else:
        result = f"{digest.hex()}  {args.input}\n"
        if args.output:
            with _atomic_output(args.output) as outf:
                outf.write(result.encode("utf-8"))
        else:
            sys.stdout.write(result)
    return 0

def main(argv: list[str] | None = None) -> int:
    """Run CLI; return a status code, with diagnostic errors on stderr."""
    argv=list(sys.argv[1:] if argv is None else argv)
    try:
        if argv and argv[0]=="dgst": return _digest_command(argv[1:])
        return _encryption_command(argv)
    except (OSError,ValueError,RuntimeError) as exc:
        print(f"[ERROR] {exc}",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
