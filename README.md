# SIEM POC: OPNsense → Graylog

POC สำหรับเตรียมตรวจ ISO/IEC 27001:2022 โดยรวม log ของ OPNsense ไว้ที่ Graylog แยก field, เติมบริบทว่า **ใคร / จากไหน / ไปไหน**, และยิง alert ไปยัง Email/Webhook

- Requirement (ภาษาไทย, ใช้คุยร่วมกัน): [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)
- Diagram (architecture, log journey, alert perspectives, integration points): [docs/architecture.html](docs/architecture.html) เปิดใน browser
- Tech stack: container แต่ละตัวใน Docker Desktop ทำอะไร และ production ต่างจาก POC อย่างไร: [docs/tech-stack.html](docs/tech-stack.html) เปิดใน browser
- Network architecture และคู่มือติดตั้ง OPNsense ในออฟฟิศ (เอกสารส่งมอบ): [docs/NETWORK-ARCHITECTURE.md](docs/NETWORK-ARCHITECTURE.md)
- บทซ้อมเกณฑ์ผ่าน POC ข้อ 5–6 (drill ตอบห้าคำถามใน 1 นาที และ walkthrough ให้ auditor ดู): [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md)

```mermaid
flowchart LR
  subgraph SRC[Log sources]
    FW[OPNsense firewall]
    SIM[Log simulator<br/>OPNsense · switch · AP<br/>every 5s]:::poc
    NAS[(Synology NAS<br/>archive)]
  end
  subgraph GL[Graylog SIEM - docker compose]
    IN[Syslog input :1514]
    PIPE[Pipeline<br/>parse · enrich · route]:::focal
    LUT[(Lookup tables<br/>asset · zone · rule · TI · web)]
    OS[(OpenSearch<br/>13 streams)]
    AL[Alert engine<br/>20 event definitions]:::focal
  end
  FW -- syslog --> IN
  FW -- syslog copy --> NAS
  SIM -. simulated .-> IN
  IN --> PIPE --> OS --> AL
  LUT --> PIPE
  AL -- SMTP --> MAIL[Email / Mailpit]
  AL -- HTTP --> HOOK[Webhook<br/>LINE OA · Teams · ticket]
  classDef focal fill:#fbeee9,stroke:#bf4520
  classDef poc stroke-dasharray: 4 3
```

> **ขอบเขต POC: ข้อมูลจำลองเท่านั้น** POC นี้แสดงว่า log ทุกประเภทถูก parse, เติมบริบท, ทำให้เกิด alert และแสดงใน dashboard ได้ครบ (ตรวจด้วย [VIZ-CHECK](#ตรวจความครบถ้วนของ-dashboard-viz-check)) การทดสอบกับอุปกรณ์หรือ log จริงอยู่นอก scope และทำใน Phase 1 หัวข้อที่ระบุว่า "Phase 1" ด้านล่างจึงเป็นคู่มือสำหรับตอนนั้น (REQUIREMENTS หัวข้อ 3)
>
> OPNsense เป็น FreeBSD จึงรันใน Docker ไม่ได้ POC นี้ใช้ **simulator** ส่ง log รูปแบบเดียวกับ OPNsense จริง (RFC5424: filterlog, suricata, audit, openvpn, dhcpd, unbound) ทำให้ pipeline เดียวกันใช้กับเครื่องจริงได้ทันที
>
> สามอย่างที่ยังไม่รู้รูปแบบจริงจึง**จำลองไว้ก่อน**: switch (แบบ Cisco IOS เช่น `%LINK-3-UPDOWN`), Wi-Fi AP (hostapd + dropbear) ซึ่งส่งแบบ RFC3164 เหมือนอุปกรณ์เครือข่ายทั่วไป และบรรทัดที่ Unbound ตอบจาก blocklist (`log-local-actions`) ต้องเทียบกับเครื่องจริงก่อนขึ้นระบบ (REQUIREMENTS หัวข้อ 9)

## เริ่มใช้งาน

ต้องมี Docker (RAM ว่าง ≥ 4 GB)

```bash
docker compose up -d
```

ครั้งแรกใช้เวลาประมาณ 1–2 นาที `provisioner` จะสร้าง input, lookup table, stream, pipeline และ alert ให้อัตโนมัติ จากนั้น `generator` จะเริ่มยิง log

| URL | ใช้ทำอะไร |
|---|---|
| http://localhost:9000 | Graylog (user `admin` / pass `admin`) |
| http://localhost:8025 | Mailpit: อีเมล alert |
| http://localhost:8088 | Webhook receiver: alert ที่จะส่งไป LINE/Teams/ticketing (refresh ทุก 5 วินาที) |

ดูว่า provisioner ทำอะไรไปบ้าง:

```bash
docker compose logs provisioner
```

## ทดลองใช้

**ดู log ที่ parse แล้ว:** Graylog › Search แล้วลอง query

```text
event_category:firewall AND fw_action:block
src_zone:Guest AND dst_zone:Server
threat_indicator:true
event_type:gui_login_failure
web_policy:block
web_category:social
event_type:dns_blocked
mac_known:false AND src_zone:LAN\-Office
event_category:(switch OR wifi)
```

**ดู alert:** Graylog › Alerts (หรือดูที่ Mailpit/Webhook) alert ส่วนใหญ่ถูกประเมินทุก 1 นาที ยกเว้น WEB-02 ทุก 5 นาที, NET-04 ทุก 10 นาที และ WEB-01 ทุก 1 ชั่วโมง (ตรวจเป็นรอบไม่ทับกันเพื่อไม่ให้ incident เดียวขึ้นซ้ำ ดูหมายเหตุใต้ตารางใน REQUIREMENTS หัวข้อ 6) ส่วน IAM-03 (admin login นอกเวลา) จะยิงเฉพาะช่วง 19:00–07:59 เวลาไทย

**ยิงทุก scenario ทันที** (ใช้ตอน demo):

```bash
docker compose run --rm --no-deps generator python /app/opnsense_simulator.py --play all
```

หรือเลือกเฉพาะบางตัว เช่น `--play port_scan c2_beacon` (มี `port_scan`, `gui_bruteforce`, `admin_login_unusual`, `config_change`, `c2_beacon`, `phishing_dns`, `vpn_bruteforce`, `guest_lateral`, `ids_web_attack`, `vpn_login_ok`, `blocked_category`, `dns_bypass`, `unknown_device`, `port_flap`, `netdev_bruteforce`, `netdev_login_unusual`, `netdev_config_change` และ 2 ตัวที่ไม่สุ่มเล่นเองเพราะเป็น alert ด้านสุขภาพของ SIEM: `integrity_fail` (OPS-02), `disk_full` (OPS-03))

simulator ส่งผลของ job บนเครื่อง SIEM ด้วย: disk check ทุกชั่วโมงและ SHA-256 manifest ทุกคืน (ผลปกติ) เพื่อให้ widget สุขภาพของ SIEM มีข้อมูล

**ทดสอบ alert "log หาย" (OPS-01):**

```bash
docker compose stop generator
```

รอประมาณ 5–6 นาทีจะมี alert แล้วค่อย `docker compose start generator` (หมายเหตุ: ตอนเริ่ม stack ครั้งแรกจะเห็น OPS-01 หนึ่งครั้ง เพราะยังไม่มี log เข้ามา)

**ปรับความถี่:** `INTERVAL_SECONDS=2 SCENARIO_RATE=0.5 docker compose up -d generator`

## ต่อกับ OPNsense จริง (Phase 1, นอก scope POC)

1. OPNsense › System › Settings › Logging › Remote › Add
   - Transport: UDP(4) หรือ TCP(4) · Hostname: IP ของเครื่องที่รัน POC · Port: `1514`
   - Applications: เลือก filter (filterlog), suricata, audit, openvpn, dhcpd, unbound (หรือเว้นว่างไว้ = ทั้งหมด)
   - **ติ๊ก RFC5424**
2. Firewall rule ที่ต้องการให้เห็น traffic ต้องเปิด "Log packets that are handled by this rule"
3. Intrusion Detection › Administration › เปิด **Enable syslog alerts**
4. Unbound DNS › Advanced › เปิด **Log Queries** (ถ้าต้องการ DNS) และถ้ามีตัวเลือก log ของ local action ให้เปิดด้วย แล้วลอง query โดเมนใน blocklist ดูว่า log ที่ได้ตรงกับ rule `19b_parse_dns_blocked` หรือไม่ ถ้าเครื่องจริงไม่ log query ที่ถูกบล็อกเลย ให้เปลี่ยน `DNS_BLOCKED` เป็น `web_policy:block` ตาม REQUIREMENTS หัวข้อ 9
5. แก้ไฟล์ใน `graylog/lookup/` ให้ตรงกับบริษัท (asset จริง, subnet จริง, rule ID จริงซึ่งดูได้จาก Firewall › Log Files › Live View)
   - `fw_rules.csv` คอลัมน์ `tag`: ใส่ `dns-bypass` ให้ rule ที่บล็อก DoT (853), DNS ออกนอก (53) และ DoH resolver เพื่อให้ WEB-02 ทำงาน
   - `web_categories.csv`: ใช้ domain ชุดเดียวกับ blocklist ที่เปิดใน Unbound (policy `block`) และหมวดที่แค่ monitor (policy `monitor`) ใส่ระดับ domain หลัก แล้ว subdomain จะ match ให้เอง
6. เทียบ log จริงกับ regex ใน `graylog/pipeline/*.rule` ถ้ารูปแบบต่างจากที่ simulator ส่ง (เช่นใช้ dnsmasq แทน ISC dhcpd) ให้แก้ rule แล้วรัน provisioner ใหม่

## ต่อ switch และ Wi-Fi AP (Phase 1–2, นอก scope POC)

ยังไม่ทราบรุ่น (Q9) simulator จึงส่ง log จาก `sw-core01` และ `ap-office01` แทน ตอนได้อุปกรณ์จริง:

1. ตั้ง syslog ของ switch และ AP ไปที่ SIEM port `1514` (production `514`) และให้ IP management อยู่ใน VLAN 99
2. ส่ง log จริงเข้ามาแล้วดูใน Search ว่าข้อความหน้าตาอย่างไร (RFC3164 ไม่มี `application_name` Graylog เก็บ "hostname tag: ข้อความ" ไว้ใน `message`)
3. แก้ regex ใน `graylog/pipeline/6*.rule` ให้ตรงกับรุ่นจริง โดยตั้ง field ชื่อเดิม (`event_type`, `net_device`, `net_port`, `src_mac`, `user`, `src_ip`) เพื่อให้ alert และ dashboard ใช้ได้ต่อ แล้วเพิ่มเคสใน `tests/pipeline_cases.json` (ใส่บรรทัดจริงใน `raw` ได้เลย runner รองรับ RFC3164)
4. ใส่ชื่อ interface ของแต่ละ SSID ใน `graylog/lookup/wifi_ssids.csv` (เช่น UniFi ใช้ `ath0`, OpenWrt ใช้ `wlan0`, `wlan0-1`)

NET-03 รู้ว่าเครื่องไหนเป็นของบริษัทจาก `assets_mac.csv` ซึ่ง `tools/sync_assets.py` สร้างจาก MAC ใน DHCP static mapping พร้อมกับ `assets.csv`

## ยิง traffic จริงผ่าน OPNsense ทดสอบ (Phase 1, นอก scope POC)

แทนที่จะให้ simulator ส่ง log ปลอมเข้า Graylog ตรง ๆ ให้ [traffic-generator](traffic-generator/traffic_generator.py) สร้าง traffic จริงผ่าน **OPNsense ทดสอบ** (ไม่ใช่ตัว production) แล้วให้ OPNsense เขียน log เอง ตัว generator ทำเฉพาะสิ่งที่ผู้ใช้ทั่วไปหรือเครื่องที่ตั้งค่าผิดทำ ได้แก่ เปิดเว็บ, DNS query (รวมถึงโดเมนทดสอบในหมวดที่ถูกบล็อก) และการพยายามใช้ DoT/DoH ส่วน scenario เชิงโจมตี (brute force, scan, C2) ยังใช้ simulator แบบ log เหมือนเดิม

**ตั้งค่า OPNsense ทดสอบ**

1. Remote logging ไปที่เครื่อง SIEM (ดูหัวข้อ "ต่อกับ OPNsense จริง")
2. Unbound DNS › Advanced: เปิด **Log Queries**
3. Unbound DNS › Blocklist: เปิด blocklist และใส่โดเมนทดสอบใน custom list: `thaicasino-bet.example`, `slot-888.example`, `adult-videos.example`, `drugs-shop.example`, `torrent-tracker.example`, `piratebay-mirror.example` (ใช้ destination address ตั้งต้น 0.0.0.0)
4. Firewall › Rules › LAN (วางไว้เหนือ rule allow และเปิด log ทุกข้อ):
   - Block TCP 853 ไป any (DoT)
   - Block TCP/UDP 53 ไปทุกที่ที่ไม่ใช่ LAN address ของ firewall
   - Block TCP 443 ไป alias `doh_resolvers` (`1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`)
5. นำ rule ID ของ 3 rule ข้างบน (ดูจาก Firewall › Log Files › Live View) ไปใส่ใน `graylog/lookup/fw_rules.csv` พร้อม tag `dns-bypass`
6. ปิด simulator แบบ log: `docker compose up -d --scale generator=0`

**รันบนเครื่องใน LAN ของ OPNsense ทดสอบ** (Linux + Docker หรือ Python 3 ก็ได้)

```bash
cd traffic-generator && OPNSENSE_DNS=192.168.1.1 docker compose up -d
```

ตรวจว่า control บน OPNsense ทำงานจริงหรือไม่ (ได้ PASS/FAIL ต่อรายการ ใช้เป็นหลักฐาน A.8.23 ได้):

```bash
python3 traffic-generator/traffic_generator.py --dns 192.168.1.1 --play all
```

## Dashboards (FR-11)

provisioner สร้าง 5 dashboard ให้อัตโนมัติ (Graylog › Dashboards) ค่าตั้งต้นแสดง 24 ชั่วโมงล่าสุด

| Dashboard | แสดงอะไร |
|---|---|
| SIEM - Overview (management) | จำนวน alert, admin login, login ล้มเหลว และ config change · ปริมาณ log ตามหมวด · alert ตามระดับ · หมวดเว็บที่ถูกบล็อก · สุขภาพของ SIEM (ตรวจ archive, disk) |
| SIEM - Firewall & network | block เทียบ pass ตามเวลา · source และ port ที่ถูกบล็อกมากที่สุด · ตาราง zone ต้นทาง × ปลายทาง · Guest พยายามเข้าโซนภายใน (A.8.22) |
| SIEM - Identity & admin | login หน้า GUI สำเร็จ/ล้มเหลว · login ล้มเหลวแยกตาม IP/user · VPN login สำเร็จ/ล้มเหลวต่อ user · VPN session (user → tunnel IP) · VPN TLS error ตาม IP · DHCP lease (IP → MAC → เครื่อง → เจ้าของ) · ตาราง config change ล่าสุด |
| SIEM - Web filtering & threat | หมวดที่บล็อกและหมวดที่ monitor · เครื่องที่เข้าหมวดต้องห้าม · การเลี่ยง DNS filtering · IDS signature · threat intel hits |
| SIEM - Switch & Wi-Fi | การต่อ Wi-Fi ตาม SSID · เครื่องในแต่ละ SSID (ต่อ/หลุด) · เครื่องที่ไม่อยู่ในทะเบียน asset · ใส่รหัส Wi-Fi ผิด · port up/down · admin login และ config change ของ switch/AP |

ถ้าแก้นิยาม dashboard ใน `provision.py` แล้วรัน provisioner ใหม่ dashboard จะถูกแทนที่ทั้งชุด (รวมถึงการแก้ใน UI) ถ้าไม่ได้แก้นิยาม จะไม่แตะของเดิม

## ตรวจความครบถ้วนของ dashboard (VIZ-CHECK)

เกณฑ์ผ่าน POC ข้อ 3 (REQUIREMENTS หัวข้อ 10) [tools/viz_check.py](tools/viz_check.py) อ่าน dashboard จาก Graylog เอง (การแก้ใน UI จึงนับด้วย) แล้วตรวจข้อมูลในช่วงที่กำหนด

| ส่วน | ตรวจอะไร | ผล |
|---|---|---|
| 1. Widgets | ทุก widget มีข้อมูล และ field ที่ widget แสดงมีค่ากี่ % | FAIL ถ้าว่าง |
| 2. Event types | ทุก `event_type` ในข้อมูลมี widget ที่แสดงรายละเอียด (ตาราง, pie, รายการข้อความ) อย่างน้อย 1 อัน กราฟปริมาณตามเวลาไม่นับ | FAIL ถ้าไม่มี |
| 3. Alerts | alert ทุกข้อเกิดอย่างน้อย 1 ครั้ง (บอกวิธียิงข้อที่ต้องยิงเอง) | WARN |
| 4. Fields | field who / what / where ที่แต่ละ `event_type` ต้องมี (`EXPECTED` ในไฟล์) และ `src_owner` ของต้นทางในโซนภายใน | WARN ถ้าต่ำกว่า `--min-fill` (95%) |

```bash
python3 tools/viz_check.py                    # 24 ชั่วโมงล่าสุด (exit 1 ถ้ามี FAIL)
python3 tools/viz_check.py --hours 1 --out reports   # เขียน reports/VIZ-CHECK_<วันเวลา>.md ด้วย
```

เมื่อเพิ่มประเภท log ใหม่ ให้เพิ่ม field ที่ต้องมีใน `EXPECTED` และเพิ่ม widget ใน `provision.py` จน VIZ-CHECK ไม่มี FAIL

## เครื่องมือ Phase 1

**Retention (Q2):** provisioner ตั้ง log ให้ค้นได้ 90 วัน และประวัติ alert 365 วัน ปรับได้ด้วย `LOG_RETENTION_DAYS` / `EVENT_RETENTION_DAYS` ใน `.env`

**User และสิทธิ์ (Q16):** ใส่ `IT_ANALYST_PASSWORD` และ `LOG_ADMIN_PASSWORD` ใน `.env` แล้วรัน `docker compose run --rm provisioner`
- `it-analyst` สำหรับทีม IT: ค้น log และแก้ pipeline/alert/dashboard ได้ แต่ลบ index, แก้ retention และจัดการ user ไม่ได้ (ทดสอบแล้วได้ 403)
- `log-admin` สำหรับกรณีฉุกเฉิน (break-glass): สิทธิ์ admin เต็ม รหัสให้ผู้บริหารถือไว้

**SHA-256 manifest (NFR-11):** [tools/log_manifest.py](tools/log_manifest.py) ใช้กับ folder archive ของ Synology ตั้งเวลาบนเครื่อง SIEM ที่ mount share ไว้

```text
# crontab: hash ไฟล์ใหม่ทุกคืน และตรวจทั้งหมดทุกวันที่ 1 (ผลส่งเข้า Graylog ถ้าไม่ผ่านจะเกิด OPS-02)
30 1 * * * python3 /opt/siem-poc/tools/log_manifest.py create /mnt/log-archive /mnt/log-manifest --syslog 127.0.0.1:1514
0  2 1 * * python3 /opt/siem-poc/tools/log_manifest.py verify /mnt/log-archive /mnt/log-manifest --syslog 127.0.0.1:1514
```

**รายงานรายเดือน RPT-01:** [tools/monthly_report.py](tools/monthly_report.py) สร้าง HTML ใน `reports/` (มีช่องให้ผู้บริหารลงชื่อทบทวน) และส่งอีเมลได้

```bash
docker compose run --rm tools /tools/monthly_report.py --last-days 1 --email-to management@example.local
```

ไม่ใส่ `--last-days` จะสรุปเดือนก่อนหน้า ตั้ง cron วันที่ 1 ของทุกเดือนได้ ควรตั้ง `REPORT_USER=it-analyst` ใน `.env` เมื่อสร้าง user แล้ว

**พื้นที่ disk (Q6, OPS-03):** ไม่ได้วัด EPS ก่อนขึ้นระบบ [tools/disk_check.py](tools/disk_check.py) จึงตรวจ disk ทุกชั่วโมงแล้วส่งผลเข้า Graylog ถ้าใช้ถึง `DISK_WARN_PCT` (75%) จะเกิด OPS-03 ให้ขยาย disk ก่อน OpenSearch หยุดเขียนที่ 95% ลองยิงใน POC ได้ด้วย `--warn 1`

```bash
docker compose run --rm tools /tools/disk_check.py / --warn 1 --syslog graylog:1514
```

## ทดสอบ pipeline กับ log ตัวอย่าง

[tests/run_pipeline_tests.py](tests/run_pipeline_tests.py) ส่ง log ตัวอย่างใน [tests/pipeline_cases.json](tests/pipeline_cases.json) ผ่าน pipeline simulator ของ Graylog แล้วเทียบ field ที่ได้ (ตอนนี้มี 53 เคส ครอบคลุมทุก parse rule, การ enrich, filterlog IPv6, DHCP แบบ dnsmasq, query ที่ถูก blocklist, switch, Wi-Fi AP และ disk check)

```bash
python3 tests/run_pipeline_tests.py            # ทุกเคส (exit 1 ถ้ามีเคสไม่ผ่าน)
python3 tests/run_pipeline_tests.py -v ipv6    # เฉพาะเคสที่ชื่อมีคำว่า ipv6 พร้อมแสดง field ทั้งหมด
```

เมื่อได้ log จริงจาก OPNsense, switch หรือ AP: copy เคสที่ใกล้เคียง ใส่บรรทัด syslog เต็มใน `raw` (RFC5424 หรือ RFC3164) แล้วใส่ field ที่คาดหวังใน `expect` (`"*"` = ต้องมี field นี้) และ field ที่ต้องไม่มีใน `absent` ถ้าไม่ผ่าน ให้แก้ regex หรือ CSV index ใน `.rule` แล้วโหลด rule ใหม่ด้วย `docker compose run --rm provisioner` ก่อนรันซ้ำ

## Sync ข้อมูลจาก OPNsense

**Asset (Q5):** [tools/sync_assets.py](tools/sync_assets.py) สร้าง `assets.csv` จาก DHCP static mapping ของ OPNsense แล้วรวมกับ `graylog/lookup/assets_static.csv` (server, firewall และเครื่องที่ไม่ได้รับ IP จาก DHCP) ใส่ข้อมูลเจ้าของไว้ใน description ของ static mapping ตามรูปแบบ `owner=somchai.k;dept=Finance;crit=medium` และเขียน `assets_mac.csv` (MAC → เครื่อง/เจ้าของ) ให้ NET-03 ด้วย ไฟล์นี้แยกออกมาเพราะ lookup แบบ CSV ของ Graylog ใช้ไม่ได้ถ้ามี key ซ้ำ รวมถึง key ว่างของเครื่องที่ไม่มี MAC

```bash
OPNSENSE_URL=https://192.168.99.1 OPNSENSE_KEY=... OPNSENSE_SECRET=... python3 tools/sync_assets.py --backend kea --insecure --dry-run
```

ใช้ `--backend kea` หรือ `--backend dnsmasq` ส่วน ISC dhcpd ไม่มี API ให้ export `config.xml` แล้วใช้ `--from-config-xml config.xml` แทน

**หมวดเว็บ (Q13):** [tools/sync_web_categories.py](tools/sync_web_categories.py) สร้าง `web_categories.csv` จาก `graylog/lookup/web_categories_sources.json` (โดเมนที่พิมพ์เอง, ไฟล์ หรือ URL ของ list, มีเพดานจำนวนโดเมนต่อแหล่ง) ใส่ `--opnsense` เพื่อดึง custom blocklist ของ Unbound มารวมด้วย แหล่งแบบ URL ปิดไว้เป็นค่าตั้งต้น

```text
# crontab: asset ทุก 15 นาที, หมวดเว็บทุกคืน (Graylog อ่าน CSV ใหม่เองภายใน 60 วินาที)
*/15 * * * * cd /opt/siem-poc && OPNSENSE_URL=... OPNSENSE_KEY=... OPNSENSE_SECRET=... python3 tools/sync_assets.py --backend kea --insecure
30 2 * * *   cd /opt/siem-poc && python3 tools/sync_web_categories.py
```

endpoint ของ OPNsense ที่ใช้ยืนยันจากเอกสาร API แล้ว แต่ยังไม่ได้ทดสอบกับเครื่องจริง ทดสอบกับ mock เท่านั้น ควรรันด้วย `--dry-run` ก่อนครั้งแรก

## ก่อนขึ้นระบบจริง (hardening)

**Syslog over TLS (NFR-05):** สร้าง CA ส่วนตัวและ cert ของเครื่อง SIEM แล้วรัน provisioner จะได้ input `OPNsense Syslog TLS 6514`

```bash
sh tools/gen_tls_certs.sh siem.example.local 192.168.99.20
docker compose up -d graylog && docker compose run --rm provisioner
```

cert อยู่ใน `tls/` ส่วน key ของ CA อยู่ใน `tls-ca/` (ทั้งสองโฟลเดอร์ไม่ถูก commit) ควรเก็บ key ของ CA ไว้นอกเครื่อง ฝั่ง OPNsense ให้ import `tls/ca.crt` ที่ System › Trust › Authorities แล้วเพิ่ม remote logging แบบ TLS ไปที่ port 6514 โดยใช้ hostname ให้ตรงกับชื่อใน cert

**พอร์ตและการเปิดเข้าถึง:** ตั้งใน `.env` เช่น `SYSLOG_HOST_PORT=514`, `SYSLOG_TLS_HOST_PORT=6514` และ `GRAYLOG_UI_BIND=<IP ใน Management VLAN>:9000` (container ฟังที่ 1514/6514 เหมือนเดิม) อย่า bind UI เป็น `0.0.0.0` และให้ firewall ของเครื่อง SIEM รับ 514/6514 จาก OPNsense เท่านั้น

**ตรวจก่อน go-live:** [tools/preflight_check.py](tools/preflight_check.py) ตรวจ `.env` และ cert แล้วแสดง PASS/WARN/FAIL (exit 1 ถ้ามี FAIL) เช่น รหัสผ่านตั้งต้น, secret ตั้งต้น, รหัสของ user RBAC ว่าง, cert หมดอายุภายใน 30 วัน และการ bind UI

```bash
python3 tools/preflight_check.py --env .env --tls-dir tls
```

## Deploy production

production ใช้ [docker-compose.prod.yml](docker-compose.prod.yml) ซึ่งต่างจาก POC ดังนี้

| | POC (`docker-compose.yml`) | Production (`docker-compose.prod.yml`) |
|---|---|---|
| Service | graylog, opensearch, mongodb + simulator, mailpit, webhook | graylog, opensearch, mongodb เท่านั้น |
| Web UI | HTTP, `127.0.0.1:9000` | **HTTPS** ด้วย cert ชุดเดียวกับ syslog TLS, bind `SIEM_HOST_IP:9000` |
| Syslog | 1514 | 514 (UDP/TCP) และ 6514 (TLS) bind `SIEM_HOST_IP` |
| Alert | Email (Mailpit) + Webhook | Email ผ่าน SMTP relay ของบริษัทเท่านั้น (Q4) |
| Docker network | subnet อัตโนมัติ | fix ไว้ที่ `DOCKER_SUBNET` (ค่าตั้งต้น 172.30.10.0/24) ไม่ให้ชน VLAN |
| Secret | มีค่าตั้งต้น | ไม่มีค่าตั้งต้น ถ้าไม่ได้ตั้งใน `.env` จะสั่ง up ไม่ได้ |

**เตรียมเครื่อง** (Ubuntu 22.04/24.04 + Docker Engine และ compose plugin, spec ตาม Q7)
- ตั้ง IP ใน Management VLAN, `timedatectl set-timezone Asia/Bangkok` และให้ NTP ชี้ไปที่ OPNsense
- mount share ของ Synology: folder archive (อ่านอย่างเดียว), folder manifest และ folder backup (เขียนได้) แล้วใส่ path ใน `.env`
- ให้ OPNsense มี host override ของ `SIEM_FQDN` ใน Unbound เพื่อให้ admin เปิด `https://<SIEM_FQDN>:9000` ได้

**ติดตั้ง**

```bash
sudo git clone https://github.com/Rabcat-dome/siem-poc.git /opt/siem && cd /opt/siem
cp .env.example .env && chmod 600 .env        # กรอกส่วน Production และ secret ทั้งหมด
sh tools/gen_tls_certs.sh siem.example.local 192.168.99.20
python3 tools/preflight_check.py --env .env --tls-dir tls --prod
docker compose -f docker-compose.prod.yml up -d
sudo deploy/install.sh
```

ย้าย `tls-ca/` (key ของ CA) ไปเก็บนอกเครื่องหลังสร้าง cert เสร็จ และตั้ง `REPORT_USER=it-analyst` เมื่อมี user นี้แล้ว

**สิ่งที่ `deploy/install.sh` ติดตั้ง** (ถ้าไม่ใช้ systemd ให้ใช้ [deploy/cron/siem.cron](deploy/cron/siem.cron) แทน)

| Unit | เวลา (เวลาไทย) | ทำอะไร |
|---|---|---|
| `siem-firewall.service` | ทุกครั้งที่ Docker start | [rule ใน DOCKER-USER](deploy/firewall/siem-docker-user.sh): syslog รับจาก `OPNSENSE_SYSLOG_IP` เท่านั้น, UI รับจาก `SIEM_ADMIN_NETS` เท่านั้น |
| `siem-sync-assets.timer` | ทุก 15 นาที | `assets.csv` จาก DHCP static mapping |
| `siem-sync-web.timer` | ทุกวัน 02:30 | `web_categories.csv` |
| `siem-manifest-create.timer` | ทุกวัน 01:30 | SHA-256 ของไฟล์ archive ใหม่ |
| `siem-manifest-verify.timer` | วันที่ 1 เวลา 02:00 | ตรวจ archive ทั้งหมด (ไม่ผ่านจะเกิด OPS-02) |
| `siem-monthly-report.timer` | วันที่ 1 เวลา 07:00 | RPT-01 ของเดือนก่อนทาง email |
| `siem-backup.timer` | ทุกวัน 03:00 | [backup](deploy/backup.sh): MongoDB, config (เข้ารหัสด้วย `BACKUP_PASSPHRASE`), `config.xml` ของ OPNsense |
| `siem-disk-check.timer` | ทุกชั่วโมง นาทีที่ 5 | [disk check](tools/disk_check.py) ของ `DISK_CHECK_PATHS` (ค่าตั้งต้น `/var/lib/docker`) ถึง `DISK_WARN_PCT` จะเกิด OPS-03 |

รัน job เองได้ด้วย `deploy/siem-job.sh <ชื่อ job>` และดู log ด้วย `journalctl -u 'siem-job@*'`

**กู้คืนจาก backup** (แต่ละชุดอยู่ใน `BACKUP_DIR/<วันเวลา>/` และตรวจไฟล์ด้วย `sha256sum -c SHA256SUMS`)

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -in siem-config.tar.gz.enc | tar -xzf - -C /opt/siem
docker compose -f docker-compose.prod.yml up -d mongodb
docker compose -f docker-compose.prod.yml exec -T mongodb mongorestore --archive --gzip --drop < graylog-mongodb.archive.gz
docker compose -f docker-compose.prod.yml up -d
```

ส่วน `opnsense-config.xml` ให้ restore ที่ OPNsense › System › Configuration › Backups

**ทดสอบแล้วบนเครื่อง POC (Mac):**
- production stack ขึ้นด้วย HTTPS, provisioner ทำงานผ่าน CA และไม่สร้าง webhook
- syslog 514 และ 6514 ถูก parse ครบ, alert ส่งผ่าน SMTP ถึง
- job manifest, report และ backup ทำงาน และ restore MongoDB ลงฐานข้อมูลเปล่าได้ครบ
- script firewall ทดสอบใน Linux container และ systemd unit ผ่าน `systemd-analyze verify`

**ยังต้องยืนยันบน Linux host จริง:**
- rule ใน `DOCKER-USER` กรอง packet ได้จริง
- `gl2_remote_ip` เป็น IP ของ OPNsense (บน Mac เป็น gateway ของ Docker เพราะ Docker Desktop ทำ NAT อีกชั้น)
- endpoint backup ของ OPNsense (`/api/core/backup/download/this`) และสิทธิ์ของ API key

## โครงสร้าง repo

```text
docker-compose.yml            # POC: mongodb, opensearch, graylog, provisioner, generator, mailpit, webhook, tools
docker-compose.prod.yml       # production: graylog (HTTPS), opensearch, mongodb, provisioner
deploy/                       # host firewall (DOCKER-USER), job runner, systemd timers / cron, backup, install.sh
generator/opnsense_simulator.py  # ยิง log แบบ OPNsense + switch + Wi-Fi AP ทุก 5 วินาที + attack scenarios
graylog/pipeline/*.rule       # parse (stage 0) → enrich (stage 1) → route (stage 2)
graylog/pipeline/opnsense.pipeline
graylog/lookup/*.csv          # asset inventory (by IP + by MAC), network zones, firewall rules (+ tag), threat intel, web categories, Wi-Fi SSIDs
provisioner/provision.py      # สร้างทุกอย่างผ่าน Graylog REST API (รันซ้ำได้)
webhook/receiver.py           # รับ HTTP notification แทน LINE/Teams/ticketing
traffic-generator/            # traffic จริงผ่าน OPNsense ทดสอบ + ตรวจว่า control บล็อกจริง
tools/log_manifest.py         # SHA-256 manifest ของ log archive (NFR-11)
tools/monthly_report.py       # รายงานรายเดือน RPT-01
tools/disk_check.py           # disk usage ของเครื่อง SIEM -> OPS-03 (แทนการวัด EPS)
tools/viz_check.py            # VIZ-CHECK: ทุก widget มีข้อมูล, ทุก event_type มี widget, field ครบ (เกณฑ์ POC)
tools/sync_assets.py          # DHCP static mapping ของ OPNsense -> assets.csv + assets_mac.csv
tools/sync_web_categories.py  # แหล่ง blocklist -> web_categories.csv
tests/                        # ชุดทดสอบ pipeline rule ผ่าน Graylog simulator
tools/gen_tls_certs.sh        # CA + cert สำหรับ syslog over TLS
tools/preflight_check.py      # ตรวจ .env และ cert ก่อนขึ้นระบบจริง
provisioner/hardening.py      # input syslog TLS 6514
reports/                      # ผลของ RPT-01 (ไม่ commit)
docs/                         # requirement + diagram
```

แก้ rule หรือ alert แล้ว apply ใหม่ (provisioner จะ update rule, pipeline และ alert ที่มีอยู่แล้ว):

```bash
docker compose run --rm provisioner
```

การ update alert ทำให้ Graylog เริ่มรอบตรวจใหม่ alert ที่ตรวจเป็นรอบไม่ทับกันจึงไม่ได้ตรวจ log ช่วงสั้น ๆ (ไม่เกินหนึ่งรอบ) ระหว่างรอบเดิมกับรอบใหม่ ถ้าจะยิง scenario ทดสอบ ให้ยิงหลัง apply เสร็จ

แก้ CSV ใน `graylog/lookup/` ไม่ต้องรันอะไร Graylog อ่านไฟล์ใหม่เองทุก 60 วินาที

## Alert ที่มีใน POC

| ID | Alert | Severity |
|---|---|---|
| NET-01 | Port scan (≥15 distinct ports / 1 นาที / source) | High |
| NET-02 | Guest network พยายามเข้า Server/LAN/Management | High |
| IAM-01 | Brute force หน้า GUI firewall | High |
| IAM-02 | Admin login จากนอก Management zone | Medium |
| IAM-03 | Admin login นอกเวลาทำงาน | Medium |
| IAM-04 | VPN brute force | High |
| CHG-01 | Firewall config ถูกแก้ไข | Low |
| THR-01 | IDS alert priority 1 | High |
| THR-02 | Firewall ปล่อยผ่าน traffic ไป/มาจาก IOC | High |
| THR-03 | DNS query ไป domain อันตราย | High |
| WEB-01 | เครื่องเดิม query หมวดที่ถูกบล็อก ≥ 10 ครั้ง/ชม. | Medium |
| WEB-02 | พยายามเลี่ยง DNS filtering (DoT 853, DNS ภายนอก, DoH) | Medium |
| OPS-01 | OPNsense หยุดส่ง log 5 นาที | High |
| OPS-02 | ตรวจ SHA-256 ของ log archive ไม่ผ่าน (ไฟล์ถูกแก้หรือหาย) | High |
| OPS-03 | disk ของ SIEM ใช้ถึง 75% (แจ้งซ้ำวันละครั้ง) | Medium |
| NET-03 | เครื่องที่ไม่อยู่ในทะเบียน asset ได้ DHCP / ต่อ Wi-Fi Staff หรือถูก port security บล็อก | Medium |
| NET-04 | port ของ switch link down ≥ 5 ครั้ง / 10 นาที | Low |
| IAM-05 | Brute force หน้า admin ของ switch/AP | High |
| IAM-06 | Admin login switch/AP จากนอก Management zone | Medium |
| CHG-02 | Config ของ switch/AP ถูกแก้ไข | Low |

High ส่งทั้ง Email และ Webhook ส่วน Medium/Low ส่ง Email อย่างเดียว รายละเอียดและ ISO mapping อยู่ใน [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md#6-alert-use-cases-ทำงานใน-poc-แล้ว)

## ข้อจำกัดของ POC (ห้ามใช้เป็น production ตามนี้)

- รหัสผ่าน `admin/admin` และ `GRAYLOG_PASSWORD_SECRET` เป็นค่าตั้งต้น ถ้าจะใช้จริงให้ตั้งใน `.env` (ดู `.env.example`) และเก็บรหัส root ไว้เป็น break-glass เหมือน `log-admin`
- OpenSearch ปิด security plugin (ไม่ได้เปิด port ออกนอก docker network) และ UI ของ POC เป็น HTTP (production เป็น HTTPS ดูหัวข้อ "Deploy production")
- alert ส่วนใหญ่ตรวจเป็นรอบไม่ทับกัน log ที่มาถึงหลังรอบของมันถูกตรวจไปแล้ว (นาฬิกาอุปกรณ์ช้า หรือ syslog แบบ TLS ที่ค้างส่งระหว่าง SIEM restart) จะไม่ทำให้เกิด alert จึงต้องตั้ง NTP ทุกอุปกรณ์ (NFR-02) และวัดความหน่วงใน Phase 1 (REQUIREMENTS หัวข้อ 9) ส่วน alert ระดับ High ที่นับเกณฑ์ (NET-02, IAM-01, IAM-04, IAM-05) ยังขึ้นซ้ำในหน้า Alerts ได้ ≤ 5 แถวต่อ incident (อีเมลฉบับเดียว RPT-01 รวมเป็นเหตุการณ์เดียวให้)
- **ใช้ข้อมูลจำลองเท่านั้นตาม scope** ข้อต่อไปนี้จึงยังไม่ได้ทดสอบกับของจริงและอยู่ใน Phase 1
- Identity (IP → ผู้ใช้) มาจาก CSV ซึ่ง sync จาก DHCP static mapping ได้ แต่ยังไม่ได้ทดสอบกับ OPNsense จริง ส่วน VPN ใช้ tunnel IP ที่ตรึงไว้ต่อ user (Client Specific Overrides) ใน `assets_static.csv`
- filterlog IPv6 และ DHCP แบบ dnsmasq ทดสอบผ่าน simulator API เท่านั้น ยังไม่เคยเจอ traffic จริง
- log ของ switch, Wi-Fi AP และ query ที่ Unbound ตอบจาก blocklist เป็นรูปแบบที่สมมติไว้ (ยังไม่ทราบรุ่นอุปกรณ์และยังไม่เห็น log จริง) ต้องเทียบกับของจริงก่อนใช้ NET-03/04, IAM-05/06, CHG-02 และ WEB-01

## ปิด / ล้างข้อมูล

หยุด POC โดยเก็บข้อมูลไว้:

```bash
docker compose down
```

ล้างข้อมูลทั้งหมดเพื่อเริ่มใหม่ (ลบ volume ที่ตั้งชื่อ และ volume ไม่มีชื่อที่ image ของ Graylog กับ MongoDB สร้างเอง):

```bash
docker compose down -v
```

คืน resource ทั้งหมดของ POC (container, volume, network และ image ที่ POC ใช้) ถ้าเคยรัน traffic generator ให้ `down` ในโฟลเดอร์ `traffic-generator/` ด้วย:

```bash
docker compose down -v --rmi all
```

ถ้าลบ container ด้วยวิธีอื่น (เช่นจากหน้า Docker Desktop) volume จะค้างอยู่ ดูได้ด้วย `docker volume ls --filter label=com.docker.compose.project=siem-poc` และลบด้วย `docker volume rm <ชื่อ>` ส่วนไฟล์ในเครื่องที่ไม่ได้อยู่ใน git คือ `.env`, `tls/`, `tls-ca/` และ `reports/`

ถอด production ออกจากเครื่อง (ทำ backup และเก็บ `tls-ca/` ไว้นอกเครื่องก่อน เพราะคำสั่งที่สองลบ log ที่ค้นได้ 90 วันและ config ของ Graylog ส่วน archive บน Synology ไม่ถูกลบ):

```bash
sudo deploy/install.sh --uninstall
docker compose -f docker-compose.prod.yml down -v --rmi all
```
