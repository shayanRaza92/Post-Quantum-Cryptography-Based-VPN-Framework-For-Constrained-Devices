"""
Reads values from the original gateways' config.py files WITHOUT importing or running them
(they are parsed with `ast`). Two uses:

  * the gateway identity seed: the dashboard keeps using the existing seed, so boards that pin the
    gateway's public key in config.h still connect. The seed is not copied anywhere else, and the
    only way to read it is load_gateway_seed(), which returns bytes for the authentication module.
  * tests that check the dashboard's defaults are exactly the original values.
"""
import ast
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

from .paths import ORIGINAL_GATEWAY_DIRS


class OriginalConfigError(RuntimeError):
    pass


@lru_cache(maxsize=None)
def _constants(path: Path) -> Dict[str, Any]:
    """Literal assignments at module level: NAME = <literal>. Other assignments are skipped."""
    try:
        tree = ast.parse(path.read_text(), filename=str(path))
    except (OSError, SyntaxError) as e:
        raise OriginalConfigError(f"cannot read {path}: {e}") from None
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return values


def original_constants(suite_key: str) -> Dict[str, Any]:
    """The literal constants of <original gateway>/config.py, without the identity seed."""
    values = dict(_constants(ORIGINAL_GATEWAY_DIRS[suite_key] / "config.py"))
    values.pop("SERVER_PRIVATE_SEED_HEX", None)
    return values


def load_gateway_seed() -> bytes:
    """The 32-byte seed of the gateway's identity key. Both original gateways use the same one."""
    seeds = set()
    for suite_key, folder in ORIGINAL_GATEWAY_DIRS.items():
        value = _constants(folder / "config.py").get("SERVER_PRIVATE_SEED_HEX")
        if not isinstance(value, str):
            raise OriginalConfigError(f"SERVER_PRIVATE_SEED_HEX not found in the {suite_key} gateway config")
        seeds.add(value.strip().lower())
    if len(seeds) != 1:
        raise OriginalConfigError("the classical and ML-KEM-512 gateway configs use different identity seeds")
    seed = bytes.fromhex(seeds.pop())
    if len(seed) != 32:
        raise OriginalConfigError("SERVER_PRIVATE_SEED_HEX must be 32 bytes (64 hex characters)")
    return seed
