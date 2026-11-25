
import os
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

envvar = "MITMPROXY_TUYAKEYS"
keyfile=os.getenv(envvar, "tgt/tuya_user/gw_ai.value.json")
# keymqtt = "lckey" # mqtt messages are encrypted using this keyname
keymqtt = "key" # mqtt messages are encrypted using this keyname
key_http = "key"

try:
    with open(keyfile, "r") as f:
        js = json.load(f)
        key = js[key_http].encode('utf-8')
except:
        raise ValueError("json keyfile needed for decryption use env:" + envvar + " as the location of gw_ai key")


def auth_decrypt(msg, aadlen=0, keyname="key"):
    if len(msg) < aadlen + 12:
        raise ValueError("payload too short for AAD + 12-byte nonce")

    aad = msg[:aadlen]
    iv = msg[aadlen:aadlen + 12]
    ciphertext_with_tag = msg[aadlen + 12:]

    key = js[keyname].encode("utf-8")

    try:
        return AESGCM(key).decrypt(
            iv,
            ciphertext_with_tag,
            aad if aadlen else None
        )
    except InvalidTag as exc:
        raise ValueError(
            f"AES-GCM authentication failed for key {keyname!r}"
        ) from exc

