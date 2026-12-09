# Download and parse the NIST ACVP test vectors for SLH-DSA.
#
# The vectors live in the ACVP-Server repository as one JSON file per algorithm mode,
# holding every parameter set. Only the SHA2 category 1 sets this implementation can be
# retargeted to are of interest, but the files are downloaded whole.

import json
import os
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

ACVP_REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE_URL = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_REVISION}/gen-val/json-files"
CACHE = Path(__file__).resolve().parents[2] / "third_party" / "cache" / "acvp"

MODES = ("keyGen", "sigGen", "sigVer")

# SHRINCS signs the context-prefixed message through `slh_dsa_sign`, which is FIPS-205
# Algorithm 22 (`slh_sign`, the pure external interface). The internal interface signs
# the message without that prefix, and the pre-hash interfaces use a domain separator
# of one; neither is reachable from the SHRINCS API.
INTERFACE = "external"
PRE_HASH = "pure"

KEY_SIZE = 16

class VectorsUnavailable(Exception):
  """The vectors could not be downloaded, and are not in the cache."""

@dataclass(frozen=True)
class KeyMaterial:
  """A FIPS-205 key pair, split into its secret and public components."""
  sk_seed: bytes
  sk_prf: bytes
  pk_seed: bytes
  root: bytes

  @property
  def seed(self) -> bytes:
    """The 3n-byte seed `slh_keygen` expands."""
    return self.sk_seed + self.sk_prf + self.pk_seed

def key_material(sk: str, pk: str) -> KeyMaterial:
  secret, public = bytes.fromhex(sk), bytes.fromhex(pk)
  assert len(secret) == 4 * KEY_SIZE, len(secret)
  assert len(public) == 2 * KEY_SIZE, len(public)
  assert public[:KEY_SIZE] == secret[2 * KEY_SIZE : 3 * KEY_SIZE]
  return KeyMaterial(secret[0:KEY_SIZE], secret[KEY_SIZE : 2 * KEY_SIZE],
                     secret[2 * KEY_SIZE : 3 * KEY_SIZE], secret[3 * KEY_SIZE :])

@dataclass(frozen=True)
class KeyGenVector:
  tc_id: int
  seed: bytes
  pk: bytes

@dataclass(frozen=True)
class SignVector:
  tc_id: int
  keys: KeyMaterial
  message: bytes
  ctx: bytes
  deterministic: bool
  randomness: Optional[bytes]
  signature: bytes

@dataclass(frozen=True)
class VerifyVector:
  tc_id: int
  pk_seed: bytes
  root: bytes
  message: bytes
  ctx: bytes
  signature: bytes
  passed: bool

def _hex(value: str) -> bytes:
  return bytes.fromhex(value) if value else b""

def _path(mode: str) -> Path:
  return CACHE / f"SLH-DSA-{mode}-FIPS205.internalProjection.json"

def url_for(mode: str) -> str:
  return f"{BASE_URL}/SLH-DSA-{mode}-FIPS205/internalProjection.json"

def _download(mode: str) -> bytes:
  request = urllib.request.Request(url_for(mode), headers={"User-Agent": "shrincs-slh-dsa-compat-test"})
  with urllib.request.urlopen(request, timeout=300) as response:
    payload = response.read()
  path = _path(mode)
  path.parent.mkdir(parents=True, exist_ok=True)
  partial = path.with_suffix(path.suffix + ".part")
  partial.write_bytes(payload)
  os.replace(partial, path)
  return payload

LOADED: dict[str, list[dict[str, Any]]] = {}

def _load(mode: str) -> list[dict[str, Any]]:
  if mode not in LOADED:
    path = _path(mode)
    try:
      payload = path.read_bytes() if path.exists() else _download(mode)
    except Exception as exc:
      raise VectorsUnavailable(f"{url_for(mode)}: {exc}") from exc
    LOADED[mode] = json.loads(payload)["testGroups"]
  return LOADED[mode]

def prefetch() -> None:
  """Fetch every mode into the cache, raising `VectorsUnavailable` on failure."""
  for mode in MODES:
    _load(mode)

def _groups(mode: str, name: str) -> list[dict[str, Any]]:
  return [g for g in _load(mode) if g["parameterSet"] == name]

def excluded(mode: str, name: str) -> set[tuple[str, str]]:
  """The (interface, pre-hash) kinds among `name`'s `mode` groups that this test cannot run."""
  return {(g["signatureInterface"], g["preHash"])
          for g in _groups(mode, name)
          if (g["signatureInterface"], g["preHash"]) != (INTERFACE, PRE_HASH)}

def included(mode: str, name: str) -> list[dict[str, Any]]:
  """The `mode` groups for `name` that use the interface `slh_dsa_sign` and `slh_dsa_verify` implement."""
  return [g for g in _groups(mode, name)
          if (g["signatureInterface"], g["preHash"]) == (INTERFACE, PRE_HASH)]

def keygen_vectors(name: str) -> list[KeyGenVector]:
  return [KeyGenVector(t["tcId"],
                       _hex(t["skSeed"]) + _hex(t["skPrf"]) + _hex(t["pkSeed"]),
                       _hex(t["pk"]))
          for g in _groups("keyGen", name) for t in g["tests"]]

def sign_vectors(name: str) -> list[SignVector]:
  out = []
  for g in included("sigGen", name):
    for t in g["tests"]:
      hedged = not g["deterministic"]
      assert ("additionalRandomness" in t) == hedged, t["tcId"]
      assert t["hashAlg"] == "none", t["tcId"]
      randomness = _hex(t["additionalRandomness"]) if hedged else None
      out.append(SignVector(t["tcId"], key_material(t["sk"], t["pk"]), _hex(t["message"]),
                            _hex(t["context"]), not hedged, randomness, _hex(t["signature"])))
  return out

def verify_vectors(name: str) -> list[VerifyVector]:
  out = []
  for g in included("sigVer", name):
    for t in g["tests"]:
      keys = key_material(t["sk"], t["pk"])
      out.append(VerifyVector(t["tcId"], keys.pk_seed, keys.root, _hex(t["message"]),
                              _hex(t["context"]), _hex(t["signature"]), t["testPassed"]))
  return out