
import os
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

keyfile=os.getenv("MITMPROXY_TUYAKEYS", "tgt/tuya_user/gw_ai.value.json")
keymqtt = "lckey" # mqtt messages are encrypted using this keyname
keymqtt = "key" # mqtt messages are encrypted using this keyname

try:
    with open(keyfile, "r") as f:
        js = json.load(f)
        key = js[keymqtt].encode('utf-8')
except:
        raise ValueError("json keyfile needed for decryption")



class Mctx:
    def __init__(
        self,
        key: bytes,
        iv: bytes,
        aad: bytes = b"",
        msg: bytes = b"",
    ):
        self.key = key
        self.keylen_bytes = len(key)
        self.iv = iv
        self.ivlen = len(iv)
        self.aad = aad
        self.aad_len = len(aad)
        self.msg = msg
        self.len = len(msg)


def decrypt_and_verify(mctx, data, cipher_name="AES-GCM"):
    """Decrypt and verify AEAD ciphertext + tag; returns plaintext or raises ValueError."""
    keylen = mctx.keylen_bytes * 8
    if keylen != len(mctx.key) * 8:
        raise ValueError(f"cipher_wrapper.c: key_len:{keylen}")

    if cipher_name != "AES-GCM":
        raise NotImplementedError("choose matching mbedtls cipher_info")

    aesgcm = AESGCM(mctx.key)
    aad = mctx.aad[:mctx.aad_len] if mctx.aad_len > 0 else None

    try:
        decrypted = aesgcm.decrypt(
            mctx.iv,
            data,
            aad,
        )
        return {
            "plaintext": decrypted,
            "olen": len(decrypted),
        }
    except Exception as exc:
        # Authentication or integrity failed
        raise ValueError("AEAD decryption/verification failed") from exc



def auth_decrypt(msg,aadlen=0,keyname='lckey'):
    # Separate msg into AAD IV data (data includes the signature)
    aad=msg[:aadlen]
    iv=msg[aadlen:aadlen+12]
    data=msg[aadlen+12:]
    mctx_dec = Mctx(key=js[keyname].encode('utf-8'), aad=aad, iv=iv)
    try:
        dec_result = decrypt_and_verify(
            mctx=mctx_dec,
            data=data,
            cipher_name="AES-GCM",
        )
        return dec_result["plaintext"]
    except ValueError as e:
        print("Verification failed:", e)
        return ""


