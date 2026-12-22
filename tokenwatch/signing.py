"""
signing.py — Ed25519 detached signatures for baselines and state (TW-I7)

OpenSSH's ssh-keygen is the crypto backend (namespace "file"), so tokenwatch
stays dependency-free: no Python crypto library is imported. A signature is a
sibling file over the exact bytes of the signed file:

    .tokenwatch.baseline      -> .tokenwatch.baseline.sig
    .tokenwatch_state         -> .tokenwatch_state.sig

Verification is deliberately conservative:

  * the signed file is read with a hard size bound and piped on stdin;
  * argv is fixed (no shell), the signature file is size-bounded, and the
    subprocess has a timeout;
  * a signature that is present but cannot be verified raises (fail closed) --
    callers decide whether that becomes a coverage gap or a hard error;
  * a missing signature is only a warning, because the CI-side check is the
    mandatory gate and existing repositories must keep working.

The trust anchor is an allowed_signers file (--allowed-signers,
TOKENWATCH_ALLOWED_SIGNERS, or .github/allowed_signers in the repo). The
signer identity defaults to the first principal in that file.

Signing uses `ssh-keygen -Y sign`; with a .pub key (or no --key and a default
public key) the private key is used through ssh-agent, so it never has to be
on the machine running the command. Key material is never printed.
"""

import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

SIGNATURE_SUFFIX = ".sig"
DEFAULT_NAMESPACE = "file"
ALLOWED_SIGNERS_ENV = "TOKENWATCH_ALLOWED_SIGNERS"
DEFAULT_ALLOWED_SIGNERS = Path(".github") / "allowed_signers"

# Bounds: baselines/state are small JSON documents, signatures are tiny.
MAX_SIGNED_BYTES = 16 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_ERROR_CHARS = 400
DEFAULT_TIMEOUT_SECONDS = 30

# Used only when --key is omitted: a public key is enough when the private
# half is in the agent.
_DEFAULT_PUBLIC_KEYS = ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub")


class SignatureError(ValueError):
    """A signature is present but could not be verified (fail closed)."""


def ssh_keygen_path():
    """Path to ssh-keygen, or None when it is not installed."""
    return shutil.which("ssh-keygen")


def signature_path(path):
    """Sibling signature path: <path>.sig."""
    return Path(str(path) + SIGNATURE_SUFFIX)


def resolve_allowed_signers(explicit=None, root="."):
    """Resolve the trust anchor, in precedence order:

    1. an explicit --allowed-signers path,
    2. $TOKENWATCH_ALLOWED_SIGNERS,
    3. <root>/.github/allowed_signers when it exists.

    Returns None when nothing is configured (signatures then cannot be
    verified, but unsigned repositories keep working unchanged).
    """
    if explicit:
        return Path(explicit)
    env = os.environ.get(ALLOWED_SIGNERS_ENV)
    if env:
        return Path(env)
    candidate = Path(root) / DEFAULT_ALLOWED_SIGNERS
    if candidate.exists():
        return candidate
    return None


def first_principal(allowed_signers):
    """First principal named in an allowed_signers file, or None."""
    try:
        text = Path(allowed_signers).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise SignatureError(
            f"cannot read allowed signers {allowed_signers}: {exc}"
        ) from exc
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        principal = line.split()[0]
        if principal:
            return principal
    return None


def read_bounded(path, limit, what):
    """Read at most `limit` bytes from path, raising SignatureError past it."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise SignatureError(f"cannot read {what} {path}: {exc}") from exc
    if len(data) > limit:
        raise SignatureError(f"{what} {path} exceeds the {limit}-byte limit")
    return data


def _regular_file(path, what):
    """True when path exists as a regular file (lstat: broken symlinks count).

    Refuses anything that exists but is not a regular file -- a symlink (even
    a broken one) or a directory must never be mistaken for an absent
    signature, and must never be read through.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise SignatureError(f"cannot stat {what} {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SignatureError(f"{what} {path} is not a regular file")
    return True


def _error_text(proc):
    raw = (proc.stderr or b"")[:MAX_ERROR_CHARS]
    text = raw.decode("utf-8", "replace").strip()
    return text or f"ssh-keygen exited with status {proc.returncode}"


def verify_detached(file_path, sig_path=None, allowed_signers=None, identity=None,
                    timeout=DEFAULT_TIMEOUT_SECONDS, namespace=DEFAULT_NAMESPACE):
    """Verify one detached OpenSSH signature, raising SignatureError on failure.

    The exact bytes of file_path are piped to
    `ssh-keygen -Y verify -f <allowed_signers> -I <identity> -n <namespace> -s <sig>`.
    No shell is involved and every input is bounded.
    """
    file_path = Path(file_path)
    sig_path = Path(sig_path) if sig_path is not None else signature_path(file_path)
    data = read_bounded(file_path, MAX_SIGNED_BYTES, "signed file")
    verify_detached_bytes(
        data, sig_path, allowed_signers=allowed_signers, identity=identity,
        timeout=timeout, namespace=namespace,
    )


def verify_detached_bytes(data, sig_path, allowed_signers=None, identity=None,
                          timeout=DEFAULT_TIMEOUT_SECONDS,
                          namespace=DEFAULT_NAMESPACE):
    """Verify a detached signature over `data` (the exact signed bytes).

    Callers that must both verify and parse a file use this so the verified
    bytes and the parsed bytes are the same read (no TOCTOU window).
    """
    sig_path = Path(sig_path)

    if allowed_signers is None:
        raise SignatureError(
            f"{sig_path} is present but no allowed signers file is configured "
            f"(pass --allowed-signers or set {ALLOWED_SIGNERS_ENV})"
        )
    allowed_signers = Path(allowed_signers)
    if not allowed_signers.is_file():
        raise SignatureError(f"allowed signers file does not exist: {allowed_signers}")

    keygen = ssh_keygen_path()
    if keygen is None:
        raise SignatureError(
            f"ssh-keygen is required to verify {sig_path} but was not found on PATH"
        )

    if identity is None:
        identity = first_principal(allowed_signers)
    if not identity:
        raise SignatureError(
            f"no signer identity: {allowed_signers} names no principal"
        )

    if not _regular_file(sig_path, "signature file"):
        raise SignatureError(f"signature file does not exist: {sig_path}")
    sig_data = read_bounded(sig_path, MAX_SIGNATURE_BYTES, "signature file")

    # Hand ssh-keygen a bounded copy of the signature instead of the original
    # path: the file is attacker-writable and could be swapped or resized
    # between our bound check and ssh-keygen's own read (TOCTOU).
    try:
        with tempfile.TemporaryDirectory(prefix="tokenwatch-verify-") as tmp:
            bounded_sig = Path(tmp) / "signature.sig"
            bounded_sig.write_bytes(sig_data)
            proc = subprocess.run(
                [keygen, "-Y", "verify", "-f", str(allowed_signers),
                 "-I", identity, "-n", namespace, "-s", str(bounded_sig)],
                input=data, capture_output=True, timeout=timeout, check=False,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SignatureError(f"could not run ssh-keygen: {exc}") from exc

    if proc.returncode != 0:
        raise SignatureError(
            f"signature {sig_path} did not verify against {allowed_signers} "
            f"for identity {identity!r}: {_error_text(proc)}"
        )


def sign_detached(file_path, key=None, namespace=DEFAULT_NAMESPACE,
                  timeout=DEFAULT_TIMEOUT_SECONDS):
    """Create <file>.sig with ssh-keygen and return the signature path.

    key may be a private key path or a .pub file whose private half is held by
    ssh-agent. When key is None the first existing default public key is used,
    so an agent-loaded key can sign without any private key on disk. The key
    contents are never read or printed by tokenwatch.
    """
    file_path = Path(file_path)
    if not file_path.is_file():
        raise SignatureError(f"not a file: {file_path}")

    keygen = ssh_keygen_path()
    if keygen is None:
        raise SignatureError("ssh-keygen is required for signing but was not found on PATH")

    key = Path(key) if key else _default_public_key()
    if key is None:
        raise SignatureError(
            "no signing key: pass --key PATH (a private key, or a .pub whose "
            "private key is loaded in ssh-agent)"
        )
    if not key.exists():
        raise SignatureError(f"signing key does not exist: {key}")

    sig_path = signature_path(file_path)
    # ssh-keygen silently keeps an existing .sig instead of replacing it, so
    # sign a staged copy of the exact bytes and atomically install the result.
    # A failed re-sign then leaves the previous signature untouched.
    with tempfile.TemporaryDirectory(prefix="tokenwatch-sign-") as tmp:
        staged = Path(tmp) / file_path.name
        try:
            shutil.copyfile(file_path, staged)
        except OSError as exc:
            raise SignatureError(f"cannot stage {file_path} for signing: {exc}") from exc
        try:
            proc = subprocess.run(
                [keygen, "-Y", "sign", "-f", str(key), "-n", namespace, str(staged)],
                capture_output=True, timeout=timeout, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SignatureError(f"could not run ssh-keygen: {exc}") from exc
        if proc.returncode != 0:
            raise SignatureError(
                f"ssh-keygen could not sign {file_path}: {_error_text(proc)}"
            )
        staged_sig = signature_path(staged)
        if not staged_sig.exists():
            raise SignatureError(
                f"ssh-keygen reported success but {staged_sig} was not written"
            )
        data = staged_sig.read_bytes()

    _atomic_write(sig_path, data)
    return sig_path


def _atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent),
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _default_public_key():
    home = Path.home() / ".ssh"
    for name in _DEFAULT_PUBLIC_KEYS:
        candidate = home / name
        if candidate.exists():
            return candidate
    return None


def check_detached_signature(file_path, data=None, allowed_signers=None,
                             identity=None, timeout=DEFAULT_TIMEOUT_SECONDS,
                             namespace=DEFAULT_NAMESPACE,
                             require_signature=False):
    """Verify <file>.sig when it exists; return (warnings, signature_or_None).

    Raises SignatureError when a signature is present but cannot be verified
    (missing trust anchor, bad signature, missing ssh-keygen), or when
    require_signature is set and there is no signature. Otherwise, with no
    signature, a configured trust anchor only warns: the CI-level presence
    check is the mandatory gate and existing repositories stay compatible.

    data, when given, is the exact file content to verify. It must be the
    same bytes the caller parsed/uses, so verification cannot race a rewrite.
    """
    file_path = Path(file_path)
    sig_path = signature_path(file_path)

    # A configured-but-missing trust anchor is a broken configuration, not a
    # reason to silently continue: fail closed whether or not a .sig exists.
    if allowed_signers is not None and not Path(allowed_signers).is_file():
        raise SignatureError(
            f"allowed signers file does not exist: {allowed_signers}"
        )

    if _regular_file(sig_path, "signature file"):
        if data is None:
            data = read_bounded(file_path, MAX_SIGNED_BYTES, "signed file")
        verify_detached_bytes(
            data, sig_path, allowed_signers=allowed_signers,
            identity=identity, timeout=timeout, namespace=namespace,
        )
        return [], sig_path

    if require_signature:
        if allowed_signers is None:
            raise SignatureError(
                f"{file_path} has no Ed25519 signature ({sig_path.name}) and "
                f"no allowed signers file is configured to verify one"
            )
        raise SignatureError(
            f"{file_path} has no Ed25519 signature ({sig_path.name}) but a "
            f"signature is required"
        )

    warnings = []
    if allowed_signers is not None:
        warnings.append(
            f"{file_path} has no Ed25519 signature ({sig_path.name}); an "
            f"allowed signers file is configured, so CI should require one "
            f"(tokenwatch sign {file_path})"
        )
    return warnings, None
