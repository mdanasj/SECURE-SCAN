import hashlib
import pickle
import requests

# DEMO: hardcoded secret and weak password hashing.
PASSWORD = "admin12345"
API_KEY = "abcdefgh12345678"


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_session(blob):
    # DEMO: insecure deserialization.
    return pickle.loads(blob)


def fetch_internal(url):
    # DEMO: TLS verification disabled.
    return requests.get(url, verify=False)
