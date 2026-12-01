from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import os
import time
import bcrypt

FAST_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")


def hash_fast(password: str, algorithm: str = "sha256") -> str:
    algo = algorithm.lower().strip()
    if algo not in FAST_ALGORITHMS:
        raise ValueError(f"Unsupported fast algorithm: {algorithm}")
    return hashlib.new(algo, password.encode("utf-8")).hexdigest()


def hash_salted_sha256(password: str, salt: str | None = None) -> tuple[str, str]:
    actual_salt = salt if salt is not None else os.urandom(16).hex()
    digest = hashlib.sha256(f"{actual_salt}:{password}".encode("utf-8")).hexdigest()
    return actual_salt, digest


def hash_bcrypt(password: str, rounds: int = 12) -> str:
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > 72:
        raise ValueError("bcrypt accepts at most 72 UTF-8 bytes.")
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def audit_fast_hash_multithreaded(
    target_hash: str,
    candidates: list[str],
    algorithm: str = "sha256",
    max_workers: int = 8,
) -> dict:
    target = target_hash.strip().lower()
    algo = algorithm.lower().strip()
    if algo not in FAST_ALGORITHMS:
        raise ValueError(f"Unsupported fast algorithm: {algorithm}")

    start = time.perf_counter()
    found_password = None
    checked = 0

    def check_candidate(word: str) -> str | None:
        candidate = word.rstrip("\r\n")
        if hashlib.new(algo, candidate.encode("utf-8")).hexdigest() == target:
            return candidate
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(check_candidate, word) for word in candidates]
        for future in as_completed(futures):
            checked += 1
            result = future.result()
            if result is not None:
                found_password = result
                break

    elapsed = max(time.perf_counter() - start, 1e-6)
    rate = checked / elapsed

    return {
        "matched": found_password is not None,
        "password": found_password,
        "attempts": checked,
        "total_candidates": len(candidates),
        "elapsed_sec": elapsed,
        "attempts_per_sec": rate,
    }


def audit_bcrypt_against_wordlist(
    target_bcrypt_hash: str,
    candidates: list[str],
    max_attempts: int = 50,
) -> dict:
    limited_candidates = candidates[:max_attempts]
    start = time.perf_counter()
    found_password = None
    attempts = 0

    stored_bytes = target_bcrypt_hash.strip().encode("utf-8")

    for word in limited_candidates:
        candidate = word.rstrip("\r\n")
        attempts += 1
        try:
            if bcrypt.checkpw(candidate.encode("utf-8"), stored_bytes):
                found_password = candidate
                break
        except ValueError:
            break

    elapsed = max(time.perf_counter() - start, 1e-6)
    return {
        "matched": found_password is not None,
        "password": found_password,
        "attempts": attempts,
        "capped_at": max_attempts,
        "elapsed_sec": elapsed,
        "attempts_per_sec": attempts / elapsed,
    }
