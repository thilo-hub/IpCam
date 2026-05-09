from mitmproxy import contentviews
from mitmproxy.contentviews._api import Contentview
from mitmproxy.utils import strutils
import tuyadecrypt
import json
import base64
#from view_nmqtt import M0QTTControlPacket

import sys
from pathlib import Path
script_dir = Path(__file__).resolve().parent / "mitmproxy-mqtt-script"
sys.path.insert(0, str(script_dir))

from mqtt_message import MQTTControlPacket

# We can decrypt this:
tuya_enc_aad = b"2.3"
keymqtt = 'lckey'


class MAQTTControlPacket(MQTTControlPacket):
    def _parse_publish_payload(self):
        base = super()._parse_publish_payload()

        # See if tuya-encrypted payload
        if self.payload[0:len(tuya_enc_aad)] == tuya_enc_aad:
            # the authenticated data bytes 3..11 are not yet examined...
            data =  tuyadecrypt.auth_decrypt(self.payload,aadlen=12,keyname=keymqtt)
            self.payload =  f" enc_{keymqtt}{strutils.bytes_to_escaped_str(data)}".encode("utf-8") 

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


class HttpTuyaContentview(Contentview):

    from mitmproxy import contentviews
    name = "tuya"
    content_types = ["application/x-www-form-urlencoded"]

    data_prefix = b"data="

    def prettify( self, data: bytes, metadata: Metadata,) -> str:
        # only look for data={hexdigits}
        if data[0:len(self.data_prefix)] == self.data_prefix:
            encdata = bytes.fromhex(data[len(self.data_prefix):])
            msg = tuyadecrypt.auth_decrypt(encdata,keyname='key')
            js = json.loads(msg.decode('utf-8'))
            data = f" data_enc:{json.dumps(js, indent=4, ensure_ascii=False)}"
        else:
            # else see if it has a json result value to decrypt
            try:
                js=json.loads(data.decode('utf-8'))
                bin=base64.b64decode(js['result'])
                msg = tuyadecrypt.auth_decrypt(bin,keyname='key').decode('utf-8')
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

contentviews.add(MQTTTuyaContentview)
contentviews.add(HttpTuyaContentview)
