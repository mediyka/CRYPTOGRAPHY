"""CryptoCore CLI: cumulative implementation through Sprint 7."""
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
from .aead import gcm, etm
from .kdf.pbkdf2 import pbkdf2_hmac_sha256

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
    parser = argparse.ArgumentParser(prog="cryptocore",description="AES-128 block cipher / authenticated encryption")
    parser.add_argument("--version",action="version",version=__version__)
    parser.add_argument("--algorithm",required=True,choices=["aes"])
    parser.add_argument("--mode",required=True,choices=[*MODES,"gcm","etm"])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--encrypt",action="store_true")
    action.add_argument("--decrypt",action="store_true")
    parser.add_argument("--key",help="AES-128 key in 32 hexadecimal characters (optional during encryption)")
    parser.add_argument("--input",required=True,help="Input binary file")
    parser.add_argument("--output",help="Output binary file")
    parser.add_argument("--iv",help="Hex IV for *decryption*; raw ciphertext input expected")
    parser.add_argument("--nonce",help="Hex GCM nonce for *decryption*; raw ciphertext+tag input expected")
    aad_group = parser.add_mutually_exclusive_group()
    aad_group.add_argument("--aad",help="Associated data (GCM/ETM only), in hexadecimal")
    aad_group.add_argument("--aad-file",help="Read large associated data from a binary file in chunks")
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

def _derive_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cryptocore derive",description="From-scratch PBKDF2-HMAC-SHA256")
    parser.add_argument("--algorithm",choices=["pbkdf2"],default="pbkdf2")
    passwords = parser.add_mutually_exclusive_group(required=True)
    passwords.add_argument("--password",help="Password in command-line argument (visible in process list)")
    passwords.add_argument("--password-file",help="Read exact raw password bytes from a file")
    passwords.add_argument("--password-env",help="Read password from an environment variable")
    parser.add_argument("--salt",help="Salt in hex; if absent generate 16 random bytes")
    parser.add_argument("--iterations",type=_positive_int,default=100000)
    parser.add_argument("--length",type=_positive_int,default=32)
    parser.add_argument("--output",help="Write derived key as binary bytes")
    return parser

def _encryption_command(argv: list[str]) -> int:
    p = _encrypt_parser()
    args = p.parse_args(argv)
    if args.iv is not None and args.nonce is not None:
        p.error("--iv and --nonce cannot be combined")
    if args.encrypt and (args.iv is not None or args.nonce is not None):
        p.error("User-supplied IV/nonce is not allowed during encryption")
    if args.mode == "ecb" and (args.iv is not None or args.nonce is not None):
        p.error("ECB does not use an IV or nonce")
    if args.mode not in ("gcm","etm") and (args.aad is not None or args.aad_file is not None):
        p.error("--aad is supported only with --mode gcm or --mode etm")
    if args.mode not in ("gcm",) and args.nonce is not None:
        p.error("--nonce is supported only by GCM")
    if args.mode == "gcm" and args.iv is not None:
        p.error("Use --nonce for GCM decryption")
    if args.aad_file is not None:
        def aad_source():
            with open(args.aad_file,"rb") as src:
                while True:
                    chunk = src.read(65536)
                    if not chunk: break
                    yield chunk
        aad = aad_source()
    else:
        aad = _hex(args.aad,"AAD") if args.aad is not None else b""
    key = _hex(args.key,"AES key",16) if args.key is not None else None
    if args.decrypt and key is None:
        p.error("--key is required for decryption")
    if args.encrypt and key is None:
        key = generate_random_bytes(16)
        print(f"[INFO] Generated random key: {key.hex()}",flush=True)
    else:
        _warn_weak(key)
    output = args.output or (args.input+(".enc" if args.encrypt else ".dec"))
    _avoid_input_overwrite(args.input,output)
    if args.mode in ("gcm","etm"):
        iv_len = 12 if args.mode == "gcm" else 16
    else:
        iv_len = 0 if args.mode == "ecb" else 16
    explicit = args.nonce if args.mode == "gcm" else args.iv
    iv = _hex(explicit,"Nonce" if args.mode == "gcm" else "IV") if explicit is not None else None
    if iv is not None and (len(iv) < 1 if args.mode == "gcm" else len(iv) != iv_len):
        p.error(f"Invalid IV/nonce length: expected {iv_len} bytes for this mode")
    with open(args.input,"rb") as fin:
        if args.encrypt and iv_len:
            iv = generate_random_bytes(iv_len)
        if args.decrypt and iv_len and iv is None:
            iv = fin.read(iv_len)
            if len(iv) != iv_len:
                raise ValueError(f"Input file is shorter than its {iv_len}-byte IV/nonce")
        with _atomic_output(output) as fout:
            if args.encrypt and iv_len:
                fout.write(iv)
            if args.mode in MODES:
                transform_stream(fin,fout,args.mode,key,iv,decrypt=args.decrypt)
            elif args.mode == "gcm":
                if args.encrypt:
                    gcm.encrypt_stream(fin,fout,key,iv,aad)
                else:
                    gcm.decrypt_stream(fin,fout,key,iv,aad)
            else:
                if args.encrypt:
                    etm.encrypt_stream(fin,fout,key,iv,aad)
                else:
                    etm.decrypt_stream(fin,fout,key,iv,aad)
    print(f"[SUCCESS] {'Encryption' if args.encrypt else 'Decryption'} completed: {output}",file=sys.stderr)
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

def _derive_command(argv: list[str]) -> int:
    args = _derive_parser().parse_args(argv)
    if args.password is not None:
        password = args.password.encode("utf-8")
    elif args.password_file is not None:
        password = Path(args.password_file).read_bytes()
    else:
        if args.password_env not in os.environ:
            raise ValueError(f"Environment variable {args.password_env!r} is not set")
        password = os.environ[args.password_env].encode("utf-8")
    salt = _hex(args.salt,"Salt") if args.salt is not None else generate_random_bytes(16)
    derived = pbkdf2_hmac_sha256(password,salt,args.iterations,args.length)
    if args.output:
        with _atomic_output(args.output) as outf:
            outf.write(derived)
    print(f"{derived.hex()} {salt.hex()}")
    return 0

def main(argv: list[str] | None = None) -> int:
    """Run CLI; return a status code, with diagnostic errors on stderr."""
    argv=list(sys.argv[1:] if argv is None else argv)
    try:
        if argv and argv[0]=="dgst": return _digest_command(argv[1:])
        if argv and argv[0]=="derive": return _derive_command(argv[1:])
        return _encryption_command(argv)
    except (OSError,ValueError,RuntimeError) as exc:
        print(f"[ERROR] {exc}",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
