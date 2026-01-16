#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import time
import json
import math
import logging
from dataclasses import dataclass, field
from typing import Dict, Tuple, Optional, List, Any

import numpy as np

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet
from ryu.lib.packet import arp, ethernet, ether_types
from ryu.lib.packet import ipv4, icmp, tcp, udp
from ryu.lib.packet import in_proto


# ===================== CONFIG =====================
MODEL_PATH    = "/home/kaiz/Desktop/KLTN-Kaiz/modeltest.pkl"
FEATURES_PATH = "/home/kaiz/Desktop/KLTN-Kaiz/feature_names.json"

ATTACK_LABEL = 1
WARMUP_SECONDS = 20

PREDICT_EVERY_SEC = 0.3
MIN_PKTS_BEFORE_PREDICT = 30
SAMPLE_EVERY_N = 10

# để demo detect/drop chắc chắn: đừng offload IPv4 flow về switch
INSTALL_IPV4_FLOWS = False

BLOCK_SECONDS = 25
REBLOCK_COOLDOWN_SEC = 5

FLOW_RECENT_SEC = 1.0
FLOW_IDLE_EVICT_SEC = 6.0

LOG_LEVEL = logging.INFO

FLOW_SERIAL_NO = 0
def get_flow_number():
    global FLOW_SERIAL_NO
    FLOW_SERIAL_NO += 1
    return FLOW_SERIAL_NO

def now() -> float:
    return time.time()

def safe_float(x, default=0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default

def norm_name(s: str) -> str:
    s = s.strip().lower()
    for ch in [" ", "_", "/", "-", "(", ")", "[", "]", "{", "}", ":", ";", ",", ".", "\t", "\n", "\r"]:
        s = s.replace(ch, "")
    return s

def mean_std_min_max(values: List[float]):
    if not values:
        return (0.0, 0.0, 0.0, 0.0)
    m = sum(values) / len(values)
    if len(values) == 1:
        return (m, 0.0, values[0], values[0])
    var = sum((v - m) ** 2 for v in values) / (len(values) - 1)
    sd = math.sqrt(var) if var > 0 else 0.0
    return (m, sd, min(values), max(values))

def load_features(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as f:
        feats = json.load(f)
    if not isinstance(feats, list) or not all(isinstance(x, str) for x in feats):
        raise ValueError("feature_names.json must be a JSON list of strings.")
    return feats

def load_model_any(path: str):
    try:
        import joblib  # type: ignore
        return joblib.load(path)
    except Exception:
        import pickle
        with open(path, "rb") as f:
            return pickle.load(f)

def label_is_attack(y: Any) -> bool:
    try:
        if isinstance(y, (int, np.integer, float)):
            return int(y) == int(ATTACK_LABEL)
        if isinstance(y, str):
            return y.strip().lower() not in ("benign", "normal")
        return str(y).strip().lower() != "benign"
    except Exception:
        return False


# ==========================
# FLOW STATS
# ==========================
FlowKey = Tuple[int, int, int, int]  # (dpid, in_port, proto, dst_port)

@dataclass
class DirStats:
    pkts: int = 0
    bytes: int = 0
    pkt_lens: List[int] = field(default_factory=list)
    iats: List[float] = field(default_factory=list)
    last_ts: Optional[float] = None

    def update(self, ts: float, pkt_len: int):
        self.pkts += 1
        self.bytes += pkt_len
        self.pkt_lens.append(pkt_len)
        if self.last_ts is not None:
            self.iats.append(max(0.0, ts - self.last_ts))
        self.last_ts = ts

@dataclass
class FlowStats:
    key: FlowKey
    start_ts: float
    end_ts: float
    seen_pkts: int = 0

    # yêu cầu của bạn: lưu ip nguồn/đích
    src_ip: str = ""
    dst_ip: str = ""

    fwd: DirStats = field(default_factory=DirStats)
    bwd: DirStats = field(default_factory=DirStats)

    fin: int = 0
    syn: int = 0
    rst: int = 0
    psh: int = 0
    ack: int = 0
    urg: int = 0

    def update_dir(self, is_fwd: bool, ts: float, pkt_len: int):
        self.end_ts = ts
        if is_fwd:
            self.fwd.update(ts, pkt_len)
        else:
            self.bwd.update(ts, pkt_len)

    def duration_s(self) -> float:
        return max(1e-6, self.end_ts - self.start_ts)

    def duration_us(self) -> float:
        return self.duration_s() * 1e6

    def _estimate_total_bytes_from_samples(self) -> float:
        if self.fwd.pkt_lens:
            avg_len = sum(self.fwd.pkt_lens) / len(self.fwd.pkt_lens)
            return float(avg_len) * float(self.seen_pkts)
        return float(self.fwd.bytes)

    def build_features(self) -> Dict[str, float]:
        dpid, in_port, proto, dst_port = self.key
        dur = self.duration_s()

        tot_fwd_pkts = float(self.seen_pkts)
        tot_bwd_pkts = float(self.bwd.pkts)
        tot_pkts = tot_fwd_pkts + tot_bwd_pkts

        tot_fwd_bytes_est = self._estimate_total_bytes_from_samples()
        tot_bwd_bytes = float(self.bwd.bytes)
        tot_bytes = tot_fwd_bytes_est + tot_bwd_bytes

        feats: Dict[str, float] = {
            "Protocol": float(proto),

            "Flow Duration": self.duration_us(),
            "Flow Packets/s": tot_pkts / dur,
            "Flow Bytes/s": tot_bytes / dur,

            "Total Fwd Packets": tot_fwd_pkts,
            "Total Backward Packets": tot_bwd_pkts,
            "Total Length of Fwd Packets": tot_fwd_bytes_est,
            "Total Length of Bwd Packets": tot_bwd_bytes,

            "FIN Flag Count": float(self.fin),
            "SYN Flag Count": float(self.syn),
            "RST Flag Count": float(self.rst),
            "PSH Flag Count": float(self.psh),
            "ACK Flag Count": float(self.ack),
            "URG Flag Count": float(self.urg),
        }

        all_lens = [float(x) for x in (self.fwd.pkt_lens + self.bwd.pkt_lens)]
        m_len, sd_len, min_len, max_len = mean_std_min_max(all_lens)
        feats.update({
            "Packet Length Mean": m_len,
            "Packet Length Std": sd_len,
            "Packet Length Min": min_len,
            "Packet Length Max": max_len,
        })

        all_iats = [float(x) for x in (self.fwd.iats + self.bwd.iats)]
        m_iat, sd_iat, min_iat, max_iat = mean_std_min_max(all_iats)
        feats.update({
            "Flow IAT Mean": m_iat,
            "Flow IAT Std": sd_iat,
            "Flow IAT Min": min_iat,
            "Flow IAT Max": max_iat,
        })
        return feats


# ==========================
# RYU APP
# ==========================
class SimpleSwitch13MLDropIP(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13MLDropIP, self).__init__(*args, **kwargs)
        self.logger.setLevel(LOG_LEVEL)

        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.datapaths: Dict[int, Any] = {}

        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(f"MODEL_PATH not found: {MODEL_PATH}")
        if not os.path.exists(FEATURES_PATH):
            raise FileNotFoundError(f"FEATURES_PATH not found: {FEATURES_PATH}")

        self.feature_names = load_features(FEATURES_PATH)
        self.feature_norm = [norm_name(x) for x in self.feature_names]
        self.model = load_model_any(MODEL_PATH)

        self.logger.info("Loaded model=%s", MODEL_PATH)
        self.logger.info("Loaded %d features=%s", len(self.feature_names), FEATURES_PATH)
        self.logger.info("INSTALL_IPV4_FLOWS=%s", INSTALL_IPV4_FLOWS)

        self.flows: Dict[FlowKey, FlowStats] = {}
        self.last_pred_seen: Dict[FlowKey, int] = {}

        # để log/anti spam
        self.blocked_until_ip: Dict[Tuple[int, int, str], float] = {}
        self.last_block_action: Dict[Tuple[int, int, str], float] = {}

        hub.spawn(self._predict_loop)
        hub.spawn(self._evict_loop)

    # ---------- FLOW MOD HELPERS ----------
    def add_flow(self, dp, priority, match, actions, cookie, buffer_id=None, idle=0, hard=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id is not None and buffer_id != ofp.OFP_NO_BUFFER:
            mod = parser.OFPFlowMod(datapath=dp, cookie=cookie, buffer_id=buffer_id,
                                    idle_timeout=idle, hard_timeout=hard,
                                    priority=priority, match=match, instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=dp, cookie=cookie,
                                    idle_timeout=idle, hard_timeout=hard,
                                    priority=priority, match=match, instructions=inst)
        dp.send_msg(mod)

    # yêu cầu: drop IP từ cổng nào
    def drop_src_ip_on_port(self, dp, in_port: int, src_ip: str, hard_seconds: int):
        parser = dp.ofproto_parser
        match = parser.OFPMatch(
            in_port=in_port,
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=src_ip
        )
        # priority cao hơn mọi flow khác
        self.add_flow(dp, 400, match, [], get_flow_number(), hard=hard_seconds)

    # ---------- SWITCH FEATURES ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # table-miss => PacketIn để học MAC + quan sát ML
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions, get_flow_number())
        self.logger.info("Installed table-miss on dp=%s", dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    # ---------- BACKGROUND LOOPS ----------
    def _evict_loop(self):
        while True:
            try:
                t = now()
                dead = [k for k, fs in self.flows.items() if (t - fs.end_ts) > FLOW_IDLE_EVICT_SEC]
                for k in dead:
                    self.flows.pop(k, None)
                    self.last_pred_seen.pop(k, None)
            except Exception as e:
                self.logger.error("Evict loop error: %s", e)
            hub.sleep(1.0)

    def _predict_loop(self):
        while True:
            try:
                self._predict_and_drop()
            except Exception as e:
                self.logger.error("Predict loop error: %s", e)
            hub.sleep(PREDICT_EVERY_SEC)

    def _predict_and_drop(self):
        t = now()
        for key, fs in list(self.flows.items()):
            if (t - fs.end_ts) > FLOW_RECENT_SEC:
                continue
            if fs.seen_pkts < MIN_PKTS_BEFORE_PREDICT:
                continue

            last_seen = self.last_pred_seen.get(key, 0)
            if fs.seen_pkts <= last_seen:
                continue
            self.last_pred_seen[key] = fs.seen_pkts

            computed = fs.build_features()
            computed_norm = {norm_name(k): v for k, v in computed.items()}

            x = np.zeros((1, len(self.feature_names)), dtype=float)
            hit = 0
            for i, fn in enumerate(self.feature_norm):
                if fn in computed_norm:
                    x[0, i] = safe_float(computed_norm[fn], 0.0)
                    hit += 1

            y = self.model.predict(x)[0]
            if not label_is_attack(y):
                continue

            dpid, in_port, proto, dst_port = key
            dp = self.datapaths.get(dpid)
            if dp is None:
                continue

            attacker_ip = fs.src_ip if fs.src_ip else "unknown"
            victim_ip   = fs.dst_ip if fs.dst_ip else "unknown"
            proto_name = {1:"ICMP", 6:"TCP", 17:"UDP"}.get(int(proto), str(proto))

            k_block = (dpid, in_port, attacker_ip)
            until = self.blocked_until_ip.get(k_block, 0.0)
            if until > t:
                continue

            last_block = self.last_block_action.get(k_block, 0.0)
            if (t - last_block) < REBLOCK_COOLDOWN_SEC:
                continue

            # ===== LOG theo đúng yêu cầu =====
            # - attack từ ip nào
            # - trạng thái gì
            # - drop ip từ cổng nào
            self.logger.warning(
                "[ATTACK=TRUE] type=DDoS proto=%s dst_port=%s src=%s -> dst=%s | "
                "dp=%s in_port=%s | pkts=%d dur=%.3fs cov=%d/%d y=%r | ACTION=DROP src_ip on dp/port (%ss)",
                proto_name, dst_port, attacker_ip, victim_ip,
                dpid, in_port, fs.seen_pkts, fs.duration_s(), hit, len(self.feature_names), y,
                BLOCK_SECONDS
            )

            # ===== DROP IP từ cổng đó =====
            if attacker_ip != "unknown":
                self.drop_src_ip_on_port(dp, in_port=in_port, src_ip=attacker_ip, hard_seconds=BLOCK_SECONDS)
            else:
                # fallback: drop theo port nếu không lấy được ip
                parser = dp.ofproto_parser
                match = parser.OFPMatch(in_port=in_port, eth_type=ether_types.ETH_TYPE_IP)
                self.add_flow(dp, 350, match, [], get_flow_number(), hard=BLOCK_SECONDS)

            self.blocked_until_ip[k_block] = t + BLOCK_SECONDS
            self.last_block_action[k_block] = t

            # clear flow stats tránh spam log
            self.flows.pop(key, None)
            self.last_pred_seen.pop(key, None)

    # ---------- PACKET IN ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']
        dpid = dp.id
        self.datapaths[dpid] = dp

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src

        # learning MAC
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = self.mac_to_port[dpid].get(dst, ofp.OFPP_FLOOD)

        # ===== ARP riêng để pingall ổn =====
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt:
            actions = [parser.OFPActionOutput(out_port)]
            data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
            dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                            in_port=in_port, actions=actions, data=data))

            if out_port != ofp.OFPP_FLOOD:
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_type=ether_types.ETH_TYPE_ARP)
                self.add_flow(dp, 50, match, actions, get_flow_number(), idle=30, hard=120)
            return

        # ===== IPv4 stats cho ML =====
        ip = pkt.get_protocol(ipv4.ipv4)
        tseg = pkt.get_protocol(tcp.tcp)
        useg = pkt.get_protocol(udp.udp)

        if ip:
            proto = int(ip.proto)
            dst_port = 0
            if tseg:
                dst_port = int(tseg.dst_port)
            elif useg:
                dst_port = int(useg.dst_port)

            key: FlowKey = (dpid, int(in_port), int(proto), int(dst_port))
            ts = now()
            pkt_len = len(msg.data)

            fs = self.flows.get(key)
            if fs is None:
                fs = FlowStats(key=key, start_ts=ts, end_ts=ts)
                self.flows[key] = fs

            fs.seen_pkts += 1
            fs.end_ts = ts

            # lưu IP theo yêu cầu
            if fs.src_ip == "":
                fs.src_ip = ip.src
                fs.dst_ip = ip.dst

            # sampling
            if fs.seen_pkts <= 30 or (fs.seen_pkts % SAMPLE_EVERY_N == 0):
                fs.update_dir(is_fwd=True, ts=ts, pkt_len=pkt_len)
                if tseg:
                    flags = int(tseg.bits)
                    fs.fin += 1 if (flags & 0x01) else 0
                    fs.syn += 1 if (flags & 0x02) else 0
                    fs.rst += 1 if (flags & 0x04) else 0
                    fs.psh += 1 if (flags & 0x08) else 0
                    fs.ack += 1 if (flags & 0x10) else 0
                    fs.urg += 1 if (flags & 0x20) else 0

        # ===== Forwarding (PacketOut) =====
        actions = [parser.OFPActionOutput(out_port)]
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                        in_port=in_port, actions=actions, data=data))

        # ===== OPTIONAL: offload IPv4 (TẮT MẶC ĐỊNH vì sẽ mất detect) =====
        if INSTALL_IPV4_FLOWS and out_port != ofp.OFPP_FLOOD and ip:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_type=ether_types.ETH_TYPE_IP)
            self.add_flow(dp, 20, match, actions, get_flow_number(), idle=20, hard=90)
