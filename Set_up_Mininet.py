from mininet.topo import Topo
from mininet.net import Mininet
from mininet.link import TCLink
from mininet.log import setLogLevel, info
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.cli import CLI

from time import sleep
from datetime import datetime
import threading
import random


class MyTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s2 = self.addSwitch('s2', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s3 = self.addSwitch('s3', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s4 = self.addSwitch('s4', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s5 = self.addSwitch('s5', cls=OVSKernelSwitch, protocols='OpenFlow13')
        s6 = self.addSwitch('s6', cls=OVSKernelSwitch, protocols='OpenFlow13')

        def H(n):
            return self.addHost(f'h{n}', cpu=1.0/20,
                                mac=f"00:00:00:00:00:{n:02d}",
                                ip=f"10.0.0.{n}/24")

        h = {i: H(i) for i in range(1, 19)}

        self.addLink(h[1], s1); self.addLink(h[2], s1); self.addLink(h[3], s1)
        self.addLink(h[4], s2); self.addLink(h[5], s2); self.addLink(h[6], s2)
        self.addLink(h[7], s3); self.addLink(h[8], s3); self.addLink(h[9], s3)
        self.addLink(h[10], s4); self.addLink(h[11], s4); self.addLink(h[12], s4)
        self.addLink(h[13], s5); self.addLink(h[14], s5); self.addLink(h[15], s5)
        self.addLink(h[16], s6); self.addLink(h[17], s6); self.addLink(h[18], s6)

        self.addLink(s1, s2)
        self.addLink(s2, s3)
        self.addLink(s3, s4)
        self.addLink(s4, s5)
        self.addLink(s5, s6)


# ======= GIAI ĐOẠN 1: LEARN PATH (siêu nhẹ) =======
def _learn_paths(net, seconds=12):
    """
    Mục tiêu:
    - Chỉ kích ARP/MAC learning + học đường đi
    - KHÔNG tạo lưu lượng nhiều (không iperf/curl)
    """
    info(f"\n[LEARN] Warmup learning paths for {seconds}s...\n")
    hosts = [net.get(f'h{i}') for i in range(1, 19)]

    end = time_now() + seconds
    while time_now() < end:
        try:
            a = random.choice(hosts)
            b = random.choice([x for x in hosts if x != a])
            # 1 ping chậm -> đủ tạo ARP + 1-2 gói ICMP
            a.popen(f'ping -c 1 -W 1 {b.IP()} > /dev/null 2>&1')
        except Exception:
            pass
        sleep(0.4)

    info("[LEARN] Done. Network has learned MAC/ARP paths.\n")


# ======= GIAI ĐOẠN 2: BENIGN THẬT (tuỳ bật) =======
def _run_benign_traffic(net):
    """
    Benign chuẩn: http + iperf3 + ping nhẹ.
    CHỈ chạy sau khi bạn muốn (mặc định: bật sau learn).
    """
    info("\n[BENIGN] Start benign servers on h1...\n")
    hosts = [net.get(f'h{i}') for i in range(1, 19)]
    h1 = net.get('h1')

    h1.popen('python3 -m http.server 80',
             cwd='/home/kaiz/',
             stdout=open('/tmp/http_h1.log', 'w'),
             stderr=open('/tmp/http_h1.log', 'w'))

    h1.popen('iperf3 -s -p 5050',
             stdout=open('/tmp/iperf3_tcp_5050.log', 'w'),
             stderr=open('/tmp/iperf3_tcp_5050.log', 'w'))
    h1.popen('iperf3 -s -u -p 5051',
             stdout=open('/tmp/iperf3_udp_5051.log', 'w'),
             stderr=open('/tmp/iperf3_udp_5051.log', 'w'))

    sleep(2)
    info("[BENIGN] Start benign clients...\n")

    def pick_client():
        return random.choice([h for h in hosts if h.name != 'h1'])

    while True:
        try:
            h = pick_client()

            if random.random() < 0.35:
                h.popen('curl -m 2 -s http://10.0.0.1/ > /dev/null 2>&1')

            if random.random() < 0.25:
                sec = random.randint(1, 2)
                h.popen(f'iperf3 -c 10.0.0.1 -p 5050 -t {sec} -P 1 > /dev/null 2>&1')

            if random.random() < 0.25:
                sec = random.randint(1, 2)
                rate = random.choice([5, 10])
                h.popen(f'iperf3 -u -c 10.0.0.1 -p 5051 -t {sec} -b {rate}M > /dev/null 2>&1')

            if random.random() < 0.25:
                dst = random.choice([x for x in hosts if x.name != h.name])
                h.popen(f'ping -c 1 -W 1 {dst.IP()} > /dev/null 2>&1')

        except Exception:
            pass

        sleep(0.6)


def time_now():
    import time
    return time.time()


def startNetwork():
    topo = MyTopo()
    c0 = RemoteController('c0', ip='127.0.0.1', port=6653)

    net = Mininet(topo=topo, link=TCLink, controller=c0, autoStaticArp=True)
    net.start()

    # Phase 1: learn only
    _learn_paths(net, seconds=12)

    # Phase 2: benign thật (nếu bạn muốn, có thể comment dòng dưới)
    # threading.Thread(target=_run_benign_traffic, args=(net,), daemon=True).start()

    CLI(net)
    net.stop()


if __name__ == '__main__':
    start = datetime.now()
    setLogLevel('info')
    startNetwork()
    end = datetime.now()
    print(end - start)
