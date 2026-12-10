# Build the SPHINCS+ reference implementation and bind to it with ctypes.
#
# The upstream repository is cloned into `third_party/sphincsplus` and compiled into a
# static library per parameter set, under `third_party/build`. Both are cached, and both
# are removed by `make clean`.
#
# Two patches are applied to the upstream sources before compiling:
#
#   * `ref/fors.c` extracts FORS key indexes LSB-first from the message digest. FIPS-205
#     Appendix A states that the standard's bit extraction is deliberately incompatible
#     with the round three reference implementation, so it is rewritten here to read the
#     digest most-significant-bit first, the way `base_2b` does.
#   * `compat_sign`, in `sphincs_shim.c`, replaces `crypto_sign_signature`, which draws
#     its message randomizer from the OS. Passing the randomizer in keeps signing
#     reproducible; the SHRINCS side is given the same value.

import ctypes
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

SPHINCS_REVISION = "7ec789ace6874d875f4bb84cb61b81155398167e"
CLONE_URL = "https://github.com/sphincs/sphincsplus.git"

THIRD_PARTY = Path(__file__).resolve().parents[2] / "third_party"
SOURCE = THIRD_PARTY / "sphincsplus"
BUILD = THIRD_PARTY / "build"
SHIM = Path(__file__).with_name("sphincs_shim.c")

# `haraka.c`, `fips202.c`, and the Haraka/SHAKE hash sources are left out: the
# SHA2-with-SHA-256 parameter sets do not reference them, and `haraka.c` does not
# compile against `context.h` on its own.
SOURCES = ("address.c", "merkle.c", "wots.c", "wotsx1.c", "utils.c", "utilsx1.c",
           "fors.c", "sign.c", "sha2.c", "hash_sha2.c", "thash_sha2_simple.c",
           "randombytes.c")

FORS_INDEXES_ORIGINAL = """\
        for (j = 0; j < SPX_FORS_HEIGHT; j++) {
            indices[i] ^= ((m[offset >> 3] >> (offset & 0x7)) & 1u) << j;
            offset++;
        }"""

FORS_INDEXES_FIPS205 = """\
        for (j = 0; j < SPX_FORS_HEIGHT; j++) {
            indices[i] = (indices[i] << 1) |
                ((m[offset >> 3] >> (7 - (offset & 0x7))) & 1u);
            offset++;
        }"""

class ReferenceUnavailable(Exception):
  """Git, a C compiler, or the upstream sources were unavailable, or a build failed."""

def _run(argv: list[str]) -> None:
  result = subprocess.run(argv, capture_output=True, text=True)
  if result.returncode != 0:
    raise ReferenceUnavailable(f"{' '.join(argv)}\n{result.stderr}")

def _git(args: list[str]) -> str:
  result = subprocess.run(["git", "-C", str(SOURCE), *args], capture_output=True, text=True)
  if result.returncode != 0:
    raise ReferenceUnavailable(f"git {' '.join(args)}\n{result.stderr}")
  return result.stdout.strip()

def _compiler() -> str:
  for candidate in [os.environ.get("CC", ""), "cc", "gcc", "clang"]:
    if candidate and shutil.which(candidate.split()[0]):
      return candidate
  raise ReferenceUnavailable("no C compiler found; set CC")

def ensure_source() -> Path:
  """Clone the pinned revision of the upstream repository, if it is not cached."""
  if not (SOURCE / ".git").exists():
    SOURCE.mkdir(parents=True, exist_ok=True)
    _run(["git", "init", "-q", str(SOURCE)])
    _git(["remote", "add", "origin", CLONE_URL])

  try:
    head = _git(["rev-parse", "HEAD"])
  except ReferenceUnavailable:
    head = "" # a freshly initialised repository has no commits yet

  if head != SPHINCS_REVISION:
    try:
      _git(["fetch", "-q", "--depth", "1", "origin", SPHINCS_REVISION])
      _git(["checkout", "-q", "FETCH_HEAD"])
    except ReferenceUnavailable:
      raise ReferenceUnavailable(f"cannot fetch {SPHINCS_REVISION} from {CLONE_URL}")
  return SOURCE

def _patched_fors(build_dir: Path) -> Path:
  """Copy `ref/fors.c` into the build directory with FIPS-205 FORS bit extraction."""
  text = (SOURCE / "ref" / "fors.c").read_text()
  if text.count(FORS_INDEXES_ORIGINAL) != 1:
    raise ReferenceUnavailable("ref/fors.c no longer contains the expected bit extraction")
  patched = build_dir / "fors.c"
  patched.write_text(text.replace(FORS_INDEXES_ORIGINAL, FORS_INDEXES_FIPS205))
  return patched

def _fingerprint(sources: list[Path], cc: str, params: str) -> str:
  digest = hashlib.sha256()
  for part in [SPHINCS_REVISION.encode(), params.encode(), cc.encode(), SHIM.read_bytes()]:
    digest.update(part + b"\0")
  for path in sources:
    digest.update(path.read_bytes() + b"\0")
  return digest.hexdigest()

class Reference:
  """ctypes bindings to one built SPHINCS+ parameter set."""

  def __init__(self, library: str):
    lib = ctypes.CDLL(library)
    sizes = []
    for name in ("pk_bytes", "sk_bytes", "sig_bytes", "seed_bytes"):
      fn = getattr(lib, f"compat_{name}")
      fn.restype = ctypes.c_size_t
      fn.argtypes = []
      sizes.append(fn())
    self.pk_bytes, self.sk_bytes, self.sig_bytes, self.seed_bytes = sizes

    keygen = getattr(lib, "crypto_sign_seed_keypair")
    keygen.restype = ctypes.c_int
    keygen.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    self._keygen = keygen

    verify = getattr(lib, "crypto_sign_verify")
    verify.restype = ctypes.c_int
    verify.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                       ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    self._verify = verify

    sign = getattr(lib, "compat_sign")
    sign.restype = None
    sign.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                     ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    self._sign = sign

  def keygen(self, seed: bytes) -> tuple[bytes, bytes]:
    """The public key and the 4n-byte secret key for a 3n-byte seed."""
    pk = ctypes.create_string_buffer(self.pk_bytes)
    sk = ctypes.create_string_buffer(self.sk_bytes)
    self._keygen(pk, sk, seed)
    return pk.raw[:self.pk_bytes], sk.raw[:self.sk_bytes]

  def sign(self, sk: bytes, optrand: bytes, message: bytes) -> bytes:
    signature = ctypes.create_string_buffer(self.sig_bytes)
    self._sign(signature, sk, optrand, message, len(message))
    return signature.raw[:self.sig_bytes]

  def verify(self, signature: bytes, message: bytes, pk: bytes) -> bool:
    return self._verify(signature, len(signature), message, len(message), pk) == 0

def build(params: str) -> Reference:
  """Compile `params` into a static library and bind to it, reusing a cached build."""
  tree = ensure_source()
  ref = tree / "ref"
  build_dir = BUILD / params
  build_dir.mkdir(parents=True, exist_ok=True)

  cc = _compiler()
  fors = _patched_fors(build_dir)
  sources = [fors if name == "fors.c" else ref / name for name in SOURCES]
  library = build_dir / "libspx.a"
  shared = build_dir / "libspx.so"
  fingerprint = build_dir / "fingerprint"
  want = _fingerprint(sources, cc, params)

  if (fingerprint.exists() and fingerprint.read_text() == want
      and library.exists() and shared.exists()):
    return Reference(str(shared))

  objects = []
  for path in list(sources) + [SHIM]:
    obj = build_dir / f"{path.stem}.o"
    _run([cc, "-c", "-O2", "-std=c99", "-fPIC", "-Wall", "-I" + str(ref),
          f"-DPARAMS={params}", str(path), "-o", str(obj)])
    objects.append(obj)

  _run(["ar", "rcs", str(library), *(str(obj) for obj in objects)])
  _run([cc, "-shared", "-o", str(shared), "-Wl,--whole-archive",
        str(library), "-Wl,--no-whole-archive"])
  fingerprint.write_text(want)
  return Reference(str(shared))