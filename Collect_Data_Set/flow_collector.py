#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
flow_collector_cic_v5.py
- PacketIn-based collector để tính đầy đủ CIC_COLUMNS (IAT, packet length stats, flags...)
- KHÔNG REST/curl. Chỉ sửa MODE trong code để đổi BENIGN/ATTACK
- ATTACK: tự phân loại protocol + style (FLOOD / LOWRATE / RANDOMDST) + SYN-flood
- Ghi nhanh bằng cơ chế "slice": mỗi EXPORT_INTERVAL giây export 1 dòng/flow-slice, rồi reset slice
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp, arp
from ryu.lib import hub

import os, csv, time, math
from collections import defaultdict, deque

MODE = "ATTACK"          
# BENIGN_LABEL = "Begin"   # Nhãn khi thu Begin-Begin
# ======================================================================

CSV_PATH = "/home/kaiz/Desktop/KLTN-Kaiz/datacollect/cic_data.csv"
VICTIM_IP = "10.0.0.1"      # để định hướng FWD/BWD ổn định (vào victim = FWD)

EXPORT_INTERVAL = 1.0       # cắt lát 1s/flow -> ghi nhanh
IDLE_TIMEOUT = 1.5          # flow im lặng > 1.5s -> export & xoá
MAX_PKTS_IN_SLICE = 2000    # chống tràn RAM nếu flood cực mạnh

# Heuristic style
FLOOD_PPS_THRESH = 800
LOWRATE_PPS_MAX  = 30
LOWRATE_MIN_DUR  = 3.0

# Random dst detection theo cửa sổ thời gian
WINDOW_SEC = 2.0
RAND_DST_IP_THRESH   = 20
RAND_DST_PORT_THRESH = 40

# ===================== CIC COLUMNS (GIỮ NGUYÊN) =====================
CIC_COLUMNS = [
    'Protocol','Flow Duration',
    'Total Fwd Packets','Total Backward Packets',
    'Fwd Packets Length Total','Bwd Packets Length Total',
    'Fwd Packet Length Max','Fwd Packet Length Min','Fwd Packet Length Mean','Fwd Packet Length Std',
    'Bwd Packet Length Max','Bwd Packet Length Min','Bwd Packet Length Mean','Bwd Packet Length Std',
    'Flow Bytes/s','Flow Packets/s',
    'Flow IAT Mean','Flow IAT Std','Flow IAT Max','Flow IAT Min',
    'Fwd IAT Total','Fwd IAT Mean','Fwd IAT Std','Fwd IAT Max','Fwd IAT Min',
    'Bwd IAT Total','Bwd IAT Mean','Bwd IAT Std','Bwd IAT Max','Bwd IAT Min',
    'Fwd PSH Flags','Bwd PSH Flags','Fwd URG Flags','Bwd URG Flags',
    'Fwd Header Length','Bwd Header Length',
    'Fwd Packets/s','Bwd Packets/s',
    'Packet Length Min','Packet Length Max','Packet Length Mean','Packet Length Std','Packet Length Variance',
    'FIN Flag Count','SYN Flag Count','RST Flag Count','PSH Flag Count','ACK Flag Count','URG Flag Count','CWE Flag Count','ECE Flag Count',
    'Down/Up Ratio',
    'Avg Packet Size','Avg Fwd Segment Size','Avg Bwd Segment Size',
    'Fwd Avg Bytes/Bulk','Fwd Avg Packets/Bulk','Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk','Bwd Avg Packets/Bulk','Bwd Avg Bulk Rate',
    'Subflow Fwd Packets','Subflow Fwd Bytes','Subflow Bwd Packets','Subflow Bwd Bytes',
    'Init Fwd Win Bytes','Init Bwd Win Bytes',
    'Fwd Act Data Packets','Fwd Seg Size Min',
    'Active Mean','Active Std','Active Max','Active Min',
    'Idle Mean','Idle Std','Idle Max','Idle Min',
    'Label','Class'
]

# TCP flags
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

# ===================== utils =====================
def mean(a): return sum(a)/float(len(a)) if a else 0.0
def variance(a):
    if len(a) < 2: return 0.0
    m = mean(a)
    return sum((x-m)**2 for x in a) / float(len(a))
def stddev(a): return math.sqrt(variance(a))

def safe(x):
    try:
        if x is None: return 0.0
        if isinstance(x, float) and (math.isnan(x) or math.isinf(x)): return 0.0
        return x
    except Exception:
        return 0.0

def proto_name(p):
    return {1:"ICMP", 6:"TCP", 17:"UDP"}.get(p, "OTHER")

# ===================== random-dst window stats =====================
class WindowStats:
    def __init__(self):
        self.q = deque()  # (ts, dst_ip, dst_port)
        self.dst_ip = defaultdict(int)
        self.dst_port = defaultdict(int)

    def add(self, ts, dip, dport):
        self.q.append((ts, dip, dport))
        self.dst_ip[dip] += 1
        self.dst_port[dport] += 1

    def prune(self, now):
        while self.q and now - self.q[0][0] > WINDOW_SEC:
            ts, dip, dport = self.q.popleft()
            self.dst_ip[dip] -= 1
            if self.dst_ip[dip] <= 0: self.dst_ip.pop(dip, None)
            self.dst_port[dport] -= 1
            if self.dst_port[dport] <= 0: self.dst_port.pop(dport, None)

    def uniq_ip(self): return len(self.dst_ip)
    def uniq_port(self): return len(self.dst_port)

# ===================== slice flow state =====================
class FlowSlice:
    """
    1 slice ~ EXPORT_INTERVAL giây (hoặc khi MAX_PKTS_IN_SLICE).
    Để tính CIC IAT, ta lưu ts list và len list trong slice.
    """
    def __init__(self, now, proto, fwd_ip, fwd_port, bwd_ip, bwd_port):
        self.proto = proto

        # định hướng
        self.fwd_ip = fwd_ip
        self.fwd_port = fwd_port
        self.bwd_ip = bwd_ip
        self.bwd_port = bwd_port

        self.first_ts = now
        self.last_ts = now
        self.last_seen = now

        self.all_ts = [now]
        self.fwd_ts = []
        self.bwd_ts = []

        self.all_len = []
        self.fwd_len = []
        self.bwd_len = []

        self.fwd_pkts = 0
        self.bwd_pkts = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0

        self.fwd_hdr_len = 0
        self.bwd_hdr_len = 0

        # flags
        self.fin_cnt = self.syn_cnt = self.rst_cnt = 0
        self.psh_cnt = self.ack_cnt = self.urg_cnt = 0
        self.ece_cnt = self.cwe_cnt = 0

        self.fwd_psh = self.bwd_psh = 0
        self.fwd_urg = self.bwd_urg = 0

        self.init_fwd_win = 0
        self.init_bwd_win = 0

        self.fwd_act_data_pkts = 0
        self.fwd_seg_size_min = 10**9

        self.slice_pkts = 0

    def add(self, ts, src_ip, src_port, dst_ip, dst_port, pkt_len,
            tcp_hdr_len=0, tcp_flags=0, tcp_win=0, has_payload=True):
        self.last_ts = ts
        self.last_seen = ts
        self.all_ts.append(ts)

        self.all_len.append(pkt_len)
        self.slice_pkts += 1

        is_fwd = (dst_ip == VICTIM_IP) if VICTIM_IP else (src_ip == self.fwd_ip and src_port == self.fwd_port)

        if is_fwd:
            self.fwd_ts.append(ts)
            self.fwd_len.append(pkt_len)
            self.fwd_pkts += 1
            self.fwd_bytes += pkt_len
            self.fwd_hdr_len += tcp_hdr_len
            if has_payload: self.fwd_act_data_pkts += 1
            if pkt_len < self.fwd_seg_size_min: self.fwd_seg_size_min = pkt_len
            if tcp_flags & TCP_PSH: self.fwd_psh += 1
            if tcp_flags & TCP_URG: self.fwd_urg += 1
            if self.fwd_pkts == 1 and tcp_win:
                self.init_fwd_win = tcp_win
        else:
            self.bwd_ts.append(ts)
            self.bwd_len.append(pkt_len)
            self.bwd_pkts += 1
            self.bwd_bytes += pkt_len
            self.bwd_hdr_len += tcp_hdr_len
            if tcp_flags & TCP_PSH: self.bwd_psh += 1
            if tcp_flags & TCP_URG: self.bwd_urg += 1
            if self.bwd_pkts == 1 and tcp_win:
                self.init_bwd_win = tcp_win

        if tcp_flags:
            if tcp_flags & TCP_FIN: self.fin_cnt += 1
            if tcp_flags & TCP_SYN: self.syn_cnt += 1
            if tcp_flags & TCP_RST: self.rst_cnt += 1
            if tcp_flags & TCP_PSH: self.psh_cnt += 1
            if tcp_flags & TCP_ACK: self.ack_cnt += 1
            if tcp_flags & TCP_URG: self.urg_cnt += 1
            if tcp_flags & TCP_ECE: self.ece_cnt += 1
            if tcp_flags & TCP_CWR: self.cwe_cnt += 1

    def duration(self):
        return max(self.last_ts - self.first_ts, 1e-6)

    def _iat_stats(self, ts_list):
        if len(ts_list) < 2:
            return 0.0, 0.0, 0.0, 0.0, []
        ts_sorted = sorted(ts_list)
        iats = [ts_sorted[i+1] - ts_sorted[i] for i in range(len(ts_sorted)-1)]
        return mean(iats), stddev(iats), max(iats), min(iats), iats

    def _len_stats(self, lst):
        if not lst:
            return 0.0, 0.0, 0.0, 0.0
        return max(lst), min(lst), mean(lst), stddev(lst)

    def export_row(self, label_str, class_str):
        dur = self.duration()
        total_pkts = self.fwd_pkts + self.bwd_pkts
        total_bytes = self.fwd_bytes + self.bwd_bytes

        # packet length stats
        if self.all_len:
            pkt_min = min(self.all_len)
            pkt_max = max(self.all_len)
            pkt_mean = mean(self.all_len)
            pkt_std = stddev(self.all_len)
            pkt_var = variance(self.all_len)
        else:
            pkt_min = pkt_max = pkt_mean = pkt_std = pkt_var = 0.0

        fwd_len_max, fwd_len_min, fwd_len_mean, fwd_len_std = self._len_stats(self.fwd_len)
        bwd_len_max, bwd_len_min, bwd_len_mean, bwd_len_std = self._len_stats(self.bwd_len)

        # IAT stats
        flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min, flow_iats = self._iat_stats(self.all_ts)
        fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min, fwd_iats = self._iat_stats(self.fwd_ts)
        bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min, bwd_iats = self._iat_stats(self.bwd_ts)

        fwd_iat_total = sum(fwd_iats) if fwd_iats else 0.0
        bwd_iat_total = sum(bwd_iats) if bwd_iats else 0.0

        flow_bytes_s = total_bytes / dur
        flow_pkts_s  = total_pkts / dur
        fwd_pkts_s   = self.fwd_pkts / dur
        bwd_pkts_s   = self.bwd_pkts / dur

        down_up_ratio = (float(self.bwd_pkts)/float(self.fwd_pkts)) if self.fwd_pkts > 0 else 0.0
        avg_pkt_size  = (total_bytes/float(total_pkts)) if total_pkts > 0 else 0.0
        avg_fwd_seg   = (self.fwd_bytes/float(self.fwd_pkts)) if self.fwd_pkts > 0 else 0.0
        avg_bwd_seg   = (self.bwd_bytes/float(self.bwd_pkts)) if self.bwd_pkts > 0 else 0.0

        # Các trường Bulk/Active/Idle: để 0 (vẫn đủ cột CIC)
        z = 0.0

        if self.fwd_seg_size_min == 10**9:
            self.fwd_seg_size_min = 0.0

        feats = {
            'Protocol': self.proto,
            'Flow Duration': dur,
            'Total Fwd Packets': self.fwd_pkts,
            'Total Backward Packets': self.bwd_pkts,
            'Fwd Packets Length Total': self.fwd_bytes,
            'Bwd Packets Length Total': self.bwd_bytes,

            'Fwd Packet Length Max': fwd_len_max,
            'Fwd Packet Length Min': fwd_len_min,
            'Fwd Packet Length Mean': fwd_len_mean,
            'Fwd Packet Length Std': fwd_len_std,

            'Bwd Packet Length Max': bwd_len_max,
            'Bwd Packet Length Min': bwd_len_min,
            'Bwd Packet Length Mean': bwd_len_mean,
            'Bwd Packet Length Std': bwd_len_std,

            'Flow Bytes/s': flow_bytes_s,
            'Flow Packets/s': flow_pkts_s,

            'Flow IAT Mean': flow_iat_mean,
            'Flow IAT Std': flow_iat_std,
            'Flow IAT Max': flow_iat_max,
            'Flow IAT Min': flow_iat_min,

            'Fwd IAT Total': fwd_iat_total,
            'Fwd IAT Mean': fwd_iat_mean,
            'Fwd IAT Std': fwd_iat_std,
            'Fwd IAT Max': fwd_iat_max,
            'Fwd IAT Min': fwd_iat_min,

            'Bwd IAT Total': bwd_iat_total,
            'Bwd IAT Mean': bwd_iat_mean,
            'Bwd IAT Std': bwd_iat_std,
            'Bwd IAT Max': bwd_iat_max,
            'Bwd IAT Min': bwd_iat_min,

            'Fwd PSH Flags': self.fwd_psh,
            'Bwd PSH Flags': self.bwd_psh,
            'Fwd URG Flags': self.fwd_urg,
            'Bwd URG Flags': self.bwd_urg,

            'Fwd Header Length': self.fwd_hdr_len,
            'Bwd Header Length': self.bwd_hdr_len,

            'Fwd Packets/s': fwd_pkts_s,
            'Bwd Packets/s': bwd_pkts_s,

            'Packet Length Min': pkt_min,
            'Packet Length Max': pkt_max,
            'Packet Length Mean': pkt_mean,
            'Packet Length Std': pkt_std,
            'Packet Length Variance': pkt_var,

            'FIN Flag Count': self.fin_cnt,
            'SYN Flag Count': self.syn_cnt,
            'RST Flag Count': self.rst_cnt,
            'PSH Flag Count': self.psh_cnt,
            'ACK Flag Count': self.ack_cnt,
            'URG Flag Count': self.urg_cnt,
            'CWE Flag Count': self.cwe_cnt,
            'ECE Flag Count': self.ece_cnt,

            'Down/Up Ratio': down_up_ratio,

            'Avg Packet Size': avg_pkt_size,
            'Avg Fwd Segment Size': avg_fwd_seg,
            'Avg Bwd Segment Size': avg_bwd_seg,

            'Fwd Avg Bytes/Bulk': z,
            'Fwd Avg Packets/Bulk': z,
            'Fwd Avg Bulk Rate': z,
            'Bwd Avg Bytes/Bulk': z,
            'Bwd Avg Packets/Bulk': z,
            'Bwd Avg Bulk Rate': z,

            'Subflow Fwd Packets': self.fwd_pkts,
            'Subflow Fwd Bytes': self.fwd_bytes,
            'Subflow Bwd Packets': self.bwd_pkts,
            'Subflow Bwd Bytes': self.bwd_bytes,

            'Init Fwd Win Bytes': self.init_fwd_win,
            'Init Bwd Win Bytes': self.init_bwd_win,

            'Fwd Act Data Packets': self.fwd_act_data_pkts,
            'Fwd Seg Size Min': self.fwd_seg_size_min,

            'Active Mean': z,'Active Std': z,'Active Max': z,'Active Min': z,
            'Idle Mean': z,'Idle Std': z,'Idle Max': z,'Idle Min': z,

            'Label': label_str,
            'Class': class_str
        }

        return [safe(feats[c]) for c in CIC_COLUMNS]

# ===================== labeling =====================
def attack_style(flow: FlowSlice, uniq_dst_ip, uniq_dst_port):
    dur = flow.duration()
    pps = (flow.fwd_pkts + flow.bwd_pkts) / dur

    # random dst ưu tiên
    if uniq_dst_ip >= RAND_DST_IP_THRESH or uniq_dst_port >= RAND_DST_PORT_THRESH:
        return "RANDOMDST", pps

    if pps >= FLOOD_PPS_THRESH:
        return "FLOOD", pps

    if dur >= LOWRATE_MIN_DUR and pps <= LOWRATE_PPS_MAX:
        return "LOWRATE", pps

    return "NORMAL", pps

def attack_label(flow: FlowSlice, style: str):
    p = proto_name(flow.proto)

    # SYN flood: TCP và SYN nhiều (trong slice)
    if flow.proto == 6 and flow.syn_cnt > 0 and flow.ack_cnt == 0:
        base = "TCP_SYN"
    else:
        base = p

    if style == "FLOOD":
        return f"{base}_FLOOD"
    if style == "LOWRATE":
        return f"{base}_LOWRATE"
    if style == "RANDOMDST":
        return f"{base}_RANDOMDST"
    return f"{base}_ATTACK"

# ===================== main app =====================
class FlowCollectorCICV5(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.datapaths = {}
        self.mac_to_port = defaultdict(dict)

        # key -> FlowSlice
        self.flows = {}
        # src_ip -> WindowStats (random dst)
        self.win = defaultdict(WindowStats)

        self._init_csv()
        self.monitor = hub.spawn(self._monitor_loop)

    def _init_csv(self):
        os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
        if not os.path.isfile(CSV_PATH):
            with open(CSV_PATH, "w", newline="") as f:
                csv.writer(f).writerow(CIC_COLUMNS)
        self.logger.info("MODE=%s CSV=%s VICTIM=%s EXPORT_INTERVAL=%.2fs",
                         MODE, CSV_PATH, VICTIM_IP, EXPORT_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.logger.info("Datapath up: %s", dp.id)
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self.logger.info("Datapath down: %s", dp.id)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _features(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # table-miss -> send packet-in
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=0, match=match, instructions=inst))
        self.logger.info("Installed table-miss on dpid=%s", dp.id)

    def _forward_learning(self, dp, msg, eth):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']
        dpid = dp.id

        self.mac_to_port[dpid][eth.src] = in_port
        if eth.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][eth.dst]
        else:
            out_port = ofp.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]
        out = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=None if msg.buffer_id != ofp.OFP_NO_BUFFER else msg.data
        )
        dp.send_msg(out)

    def _flow_key(self, proto, src_ip, src_port, dst_ip, dst_port):
        """
        Key theo 2 chiều + victim-based direction:
        - Nếu dst == victim => fwd = src->victim
        - Nếu src == victim => fwd = other->victim (đảo lại) để thống nhất hướng
        """
        if VICTIM_IP:
            if dst_ip == VICTIM_IP:
                return (proto, src_ip, src_port, dst_ip, dst_port, "toVictim")
            if src_ip == VICTIM_IP:
                return (proto, dst_ip, dst_port, src_ip, src_port, "toVictim")
        # fallback: canonical order
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        if a <= b:
            return (proto, src_ip, src_port, dst_ip, dst_port, "canon")
        return (proto, dst_ip, dst_port, src_ip, src_port, "canon")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        # Bỏ LLDP
        if eth.ethertype == 0x88cc:
            return

        # ARP: forward nhưng KHÔNG tính vào dataset CIC
        if pkt.get_protocol(arp.arp):
            self._forward_learning(dp, msg, eth)
            return

        ip4 = pkt.get_protocol(ipv4.ipv4)
        if ip4 is None:
            self._forward_learning(dp, msg, eth)
            return

        proto = ip4.proto
        src_ip = ip4.src
        dst_ip = ip4.dst

        # ports + tcp info
        src_port = 0
        dst_port = 0
        tcp_hdr_len = 0
        tcp_flags = 0
        tcp_win = 0

        tcp_h = pkt.get_protocol(tcp.tcp)
        udp_h = pkt.get_protocol(udp.udp)
        icmp_h = pkt.get_protocol(icmp.icmp)

        if tcp_h:
            src_port = tcp_h.src_port
            dst_port = tcp_h.dst_port
            tcp_hdr_len = tcp_h.offset * 4
            tcp_flags = tcp_h.bits
            tcp_win = tcp_h.window_size or 0
        elif udp_h:
            src_port = udp_h.src_port
            dst_port = udp_h.dst_port
        else:
            # ICMP / OTHER
            src_port = 0
            dst_port = 0

        ts = time.time()
        pkt_len = msg.total_len

        # update random dst window
        ws = self.win[src_ip]
        ws.add(ts, dst_ip, dst_port)
        ws.prune(ts)

        key = self._flow_key(proto, src_ip, src_port, dst_ip, dst_port)
        flow = self.flows.get(key)
        if flow is None:
            # xác định fwd/bwd cho FlowSlice (theo key đã chuẩn hoá)
            _, fwd_ip, fwd_p, bwd_ip, bwd_p, _tag = key
            flow = FlowSlice(ts, proto, fwd_ip, fwd_p, bwd_ip, bwd_p)
            self.flows[key] = flow

        # has_payload: đơn giản hoá (TCP SYN thường không payload)
        has_payload = True
        if tcp_h and (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
            has_payload = False

        flow.add(ts, src_ip, src_port, dst_ip, dst_port, pkt_len,
                 tcp_hdr_len=tcp_hdr_len,
                 tcp_flags=tcp_flags,
                 tcp_win=tcp_win,
                 has_payload=has_payload)

        # nếu flood quá mạnh -> cắt sớm để ghi
        if flow.slice_pkts >= MAX_PKTS_IN_SLICE:
            self._export_one(key, flow, force=True)

        # forward
        self._forward_learning(dp, msg, eth)

    def _export_one(self, key, flow: FlowSlice, force=False):
        now = time.time()
        # lấy random stats theo srcIP (fwd_ip không chắc là src, nhưng ta dùng src window theo fwd_ip để ổn định)
        # nếu victim-based, fwd_ip thường là attacker side -> phù hợp detect random
        ws = self.win.get(flow.fwd_ip)
        uniq_ip = ws.uniq_ip() if ws else 0
        uniq_port = ws.uniq_port() if ws else 0

        if MODE.upper() == "BENIGN":
            label_str = "BENIGN_LABEL"
            class_str = "Benign"
        else:
            style, _pps = attack_style(flow, uniq_ip, uniq_port)
            label_str = attack_label(flow, style)
            class_str = "Attack"

        row = flow.export_row(label_str, class_str)

        with open(CSV_PATH, "a", newline="") as f:
            csv.writer(f).writerow(row)

        # reset slice (giữ identity, reset thống kê)
        # tạo slice mới bắt đầu từ now để tiếp tục thu liên tục
        proto = flow.proto
        fwd_ip, fwd_p = flow.fwd_ip, flow.fwd_port
        bwd_ip, bwd_p = flow.bwd_ip, flow.bwd_port
        self.flows[key] = FlowSlice(now, proto, fwd_ip, fwd_p, bwd_ip, bwd_p)

    def _monitor_loop(self):
        while True:
            now = time.time()
            # export theo slice time / idle timeout
            for key, flow in list(self.flows.items()):
                age = now - flow.first_ts
                idle = now - flow.last_seen

                if age >= EXPORT_INTERVAL:
                    self._export_one(key, flow)
                elif idle >= IDLE_TIMEOUT and (flow.fwd_pkts + flow.bwd_pkts) > 0:
                    # flow kết thúc -> export lần cuối và xoá
                    self._export_one(key, flow, force=True)
                    # sau export_one đã reset slice; nếu idle lâu thì xoá hẳn để nhẹ
                    self.flows.pop(key, None)

            hub.sleep(0.2)
