from mitmproxy import contentviews
from mitmproxy.contentviews._api import Contentview
from mitmproxy.utils import strutils
from mitmproxy.contentviews import Contentview, Metadata

import json
import base64
import tuyadecrypt

import sys
from pathlib import Path

script_dir = Path(__file__).resolve().parent / "mitmproxy-mqtt-script"
sys.path.insert(0, str(script_dir))

from mqtt_message import MQTTControlPacket


# Marks a Tuya-encrypted MQTT payload.
tuya_enc_aad = b"2.3"

# Name of the MQTT key entry in the JSON key file.
key_mqtt = "lckey"
# Name of the http  key entry in the JSON key file.
key_http = 'key'


class MAQTTControlPacket(MQTTControlPacket):
    def _decode_tuya_mqtt_payload(self):
        """
        Decode a Tuya-encrypted MQTT PUBLISH payload.

        Expected encrypted payload layout:

            b"2.3" + AAD(8 bytes) + IV/nonce(12 bytes) + ciphertext + GCM tag

        The first four bytes are the Tuya protocol marker b"2.3".
        tuyadecrypt.auth_decrypt() is called with aadlen=12, so it treats the
        first 12 bytes (b"2.3" plus the following 8 bytes) as AES-GCM AAD.
        """

        # Only attempt decryption when the payload has the Tuya marker.
        if self.payload[:len(tuya_enc_aad)] != tuya_enc_aad:
            return

        try:
            # Decrypt the payload.
            #
            # aadlen=12 means:
            #   bytes 0..11  = authenticated associated data (AAD)
            #   bytes 12..23 = AES-GCM IV / nonce
            #   bytes 24..   = ciphertext + 16-byte GCM authentication tag
            data = tuyadecrypt.auth_decrypt(
                self.payload,
                aadlen=12,
                keyname=key_mqtt
            )

            # Try to interpret the decrypted bytes as JSON.
            try:
                decoded = json.loads(data.decode("utf-8"))

                # Compact JSON is preferable inside the one-line MQTT
                # packet summary produced by pprint().
                readable = json.dumps(
                    decoded,
                    ensure_ascii=False,
                    separators=(", ", ": ")
                )

            except (UnicodeDecodeError, json.JSONDecodeError):
                # Not JSON: show the decrypted bytes in escaped form.
                readable = strutils.bytes_to_escaped_str(data)

            # Replace the encrypted payload with a readable representation.
            self.payload = (
                f" enc_{key_mqtt}{readable}"
                .encode("utf-8")
            )

        except Exception as exc:
            # Decryption or authentication failed. Keep the original payload
            # and show a short diagnostic instead of crashing the parser.
            self.payload = (
                f" enc_{key_mqtt} DECRYPTION_FAILED: {exc} "
                f"{strutils.bytes_to_escaped_str(self.payload)}"
                .encode("utf-8")
            )

    def _parse_publish_payload(self):
        # Let the base MQTT parser parse the normal MQTT PUBLISH fields,
        # including topic and payload.
        base = super()._parse_publish_payload()

        # Decrypt/decode the Tuya payload, if it is encrypted.
        self._decode_tuya_mqtt_payload()

        # Return whatever the parent parser returned.
        return base

class MQTTTuyaContentview(Contentview):
    def prettify(
        self,
        data: bytes,
        metadata: Metadata,
    ) -> str:
        omsg = ''
        while data:
            mqtt_packet = MAQTTControlPacket(data)
            msg = mqtt_packet.pprint()
            data = mqtt_packet.unparsed
            omsg += msg
            if data:
                omsg += '\n'
        return omsg

    def render_priority(self, data: bytes, metadata: contentviews.Metadata) -> float:
        if metadata.content_type:
            return 0  # return a value > 1 to make sure the custom view is automatically selected
        return 2



class MQTTTuyaContentview(Contentview):
    def prettify(
        self,
        data: bytes,
        metadata: Metadata,
    ) -> str:
        omsg = ''
        while data:
            mqtt_packet = MAQTTControlPacket(data)
            msg = mqtt_packet.pprint()
            data = mqtt_packet.unparsed
            omsg += msg
            if data:
                omsg += '\n'
        return omsg

    def render_priority(self, data: bytes, metadata: contentviews.Metadata) -> float:
        if metadata.content_type:
            return 0  # return a value > 1 to make sure the custom view is automatically selected
        return 2



def json_beautify(data: bytes) -> str:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return f"ERR: not valid JSON ({exc}): {data.hex()}"

    return json.dumps(
        obj,
        indent=2,
        ensure_ascii=False,
        sort_keys=False
    )

class HttpTuyaContentview(Contentview):

    from mitmproxy import contentviews
    name = "tuya"
    content_types = ["application/x-www-form-urlencoded"]

    data_prefix = b"data="

    def prettify( self, data: bytes, metadata: Metadata,) -> str:
        # only look for data={hexdigits}
        if data[0:len(self.data_prefix)] == self.data_prefix:
            ##encdata = bytes.fromhex(data[len(self.data_prefix):])
            encdata = bytes.fromhex(data[len(self.data_prefix):].decode('utf-8'))
            iv = encdata[0:12]
            msg = tuyadecrypt.auth_decrypt(encdata,keyname=key_http)
            data = f" data_enc(key={key_http},iv={iv.decode('utf-8')}):{json_beautify(msg)}"
        else:
            # else see if it has a json result value to decrypt
            try:
                js=json.loads(data.decode('utf-8'))
                bin=base64.b64decode(js['result'])
                msg = tuyadecrypt.auth_decrypt(bin,keyname=key_http).decode('utf-8')
                js['result_dec'] = json.loads(msg)
                data = json.dumps(js, indent=4, ensure_ascii=False)

            except Exception as exc:
                return f" ERR: {data.hex()}"
              
        return data

    def render_priority(self, data: bytes, metadata: contentviews.Metadata) -> float:
        
        # headers only available via metadata.flow
        try:
            request = metadata.flow.request
        except Exception as exc:
            return 0.0

        # Look for User-Agent
        ua = None
        for k, v in request.headers.fields:
            if k.lower() == b"user-agent":
                ua = v
                break

        if ua and b"TUYA_IOT_SDK" in ua:
            return 10.0  # high priority for Tuya

        return 0.0

contentviews.add(HttpTuyaContentview)
contentviews.add(MQTTTuyaContentview)
