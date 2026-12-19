from __future__ import annotations

import socket
from collections import deque

from codec import BaseCodec, PlainCodec
from protocol import HEADER_SIZE, MAX_PAYLOAD_SIZE, Packet, PacketType

RECV_BUFFER = HEADER_SIZE + MAX_PAYLOAD_SIZE + 64


class UDPChannel:
    def __init__(
        self,
        bind_ip: str,
        bind_port: int,
        codec: BaseCodec | None = None,
        timeout: float = 1.0,
        max_retries: int = 5,
        verbose: bool = True,
    ) -> None:
        self.codec = codec or PlainCodec()
        self.timeout = timeout
        self.max_retries = max_retries
        self.verbose = verbose
        self._msg_counter = 0
        self._completed_msgs = deque(maxlen=100)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_ip, bind_port))

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    def close(self) -> None:
        self.sock.close()

    def _next_msg_id(self) -> int:
        self._msg_counter = (self._msg_counter + 1) % 65536
        return self._msg_counter

    def _send_ack(self, dest, msg_id: int, seq_num: int) -> None:
        ack = Packet(
            pkt_type=PacketType.ACK,
            msg_id=msg_id,
            seq_num=seq_num,
            total_chunks=0,
        )
        self.sock.sendto(ack.pack(), dest)

    def send_message(self, dest, data: bytes) -> None:
        encoded = self.codec.encode(data)
        chunks = [
            encoded[i : i + MAX_PAYLOAD_SIZE]
            for i in range(0, len(encoded), MAX_PAYLOAD_SIZE)
        ] or [b""]
        msg_id = self._next_msg_id()
        total = len(chunks)
        prev_timeout = self.sock.gettimeout()
        self.sock.settimeout(self.timeout)
        try:
            for seq, chunk in enumerate(chunks):
                pkt = Packet(
                    pkt_type=PacketType.DATA,
                    msg_id=msg_id,
                    seq_num=seq,
                    total_chunks=total,
                    payload=chunk,
                )
                raw_pkt = pkt.pack()
                acked = False
                for attempt in range(1, self.max_retries + 1):
                    tag = "TX" if attempt == 1 else "RETRY"
                    self._log(
                        f"[{tag}] msg={msg_id} | Sending chunk {seq + 1}/{total} "
                        f"({len(chunk)} B) | attempt {attempt}/{self.max_retries}"
                    )
                    self.sock.sendto(raw_pkt, dest)
                    try:
                        while True:
                            resp_raw, addr = self.sock.recvfrom(RECV_BUFFER)
                            try:
                                resp = Packet.unpack(resp_raw)
                            except ValueError:
                                continue
                            if (
                                resp.pkt_type == PacketType.DATA
                                and (addr, resp.msg_id) in self._completed_msgs
                            ):
                                self._send_ack(addr, resp.msg_id, resp.seq_num)
                                self._log(
                                    f"[DUP] msg={resp.msg_id} | Re-ACKed chunk "
                                    f"{resp.seq_num + 1}/{resp.total_chunks}"
                                )
                                continue
                            if (
                                addr == dest
                                and resp.pkt_type == PacketType.ACK
                                and resp.msg_id == msg_id
                                and resp.seq_num == seq
                            ):
                                self._log(
                                    f"[ACK] msg={msg_id} | Chunk {seq + 1}/{total} confirmed"
                                )
                                acked = True
                                break
                    except socket.timeout:
                        self._log(
                            f"[TIMEOUT] msg={msg_id} | No ACK for chunk {seq + 1}/{total}"
                        )
                        continue
                    if acked:
                        break
                if not acked:
                    raise TimeoutError(
                        f"No ACK from {dest} for msg_id={msg_id}, seq={seq}/{total - 1}"
                    )
        finally:
            self.sock.settimeout(prev_timeout)

    def receive_message(self):
        buffers = {}
        totals = {}
        while True:
            raw, addr = self.sock.recvfrom(RECV_BUFFER)
            try:
                pkt = Packet.unpack(raw)
            except ValueError:
                continue
            if pkt.pkt_type != PacketType.DATA:
                continue
            self._send_ack(addr, pkt.msg_id, pkt.seq_num)
            key = (addr, pkt.msg_id)
            if key in self._completed_msgs:
                self._log(
                    f"[RX-DUP] msg={pkt.msg_id} | Duplicate chunk "
                    f"{pkt.seq_num + 1}/{pkt.total_chunks} -> re-ACK sent"
                )
                continue
            self._log(
                f"[RX] msg={pkt.msg_id} | Received chunk "
                f"{pkt.seq_num + 1}/{pkt.total_chunks} ({len(pkt.payload)} B) -> ACK sent"
            )
            buffers.setdefault(key, {})[pkt.seq_num] = pkt.payload
            totals[key] = pkt.total_chunks
            if len(buffers[key]) == totals[key]:
                ordered = b"".join(buffers[key][i] for i in range(totals[key]))
                del buffers[key]
                del totals[key]
                self._completed_msgs.append(key)
                return self.codec.decode(ordered), addr
