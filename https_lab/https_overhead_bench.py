import sys, json
sys.path.insert(0, ".")
from seclab_codec import SecLabHTTPSCodec

codec = SecLabHTTPSCodec(log_file=None)

test_cmd = "CYBER_N201_LAB"  # 15 bytes -> we need exactly matching 12B test like others, use same 12B sample
sample_12b = b"CYBER_N201_LA"[:12]
bigtest = ("CHUNK_TEST_" * 365).encode("utf-8")

def plain_https_size(payload: bytes) -> int:
    # Plain variant: raw JSON wrapping, no encryption
    wrapped = json.dumps({"agent": "victim1", "cmd": payload.decode("utf-8", errors="replace")}).encode("utf-8")
    return len(wrapped)

def obf_https_size(payload: bytes) -> int:
    return len(codec.encode(payload))

for label, payload in [("Small Command (12B)", sample_12b), ("4KB Payload (bigtest)", bigtest)]:
    raw = len(payload)
    plain_enc = plain_https_size(payload)
    obf_enc   = obf_https_size(payload)
    plain_pct = round(((plain_enc - raw) / raw) * 100, 2)
    obf_pct   = round(((obf_enc - raw) / raw) * 100, 2)
    print(f"{label}: raw={raw}B | PLAIN encoded={plain_enc}B ({plain_pct}%) | OBFUSCATED encoded={obf_enc}B ({obf_pct}%)")
