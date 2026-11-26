# SRX Custom Applications and Schedulers

A hands-on Juniper SRX lab covering custom applications, application sets, time-based security policies (schedulers), and verification using match-policies, session logs, hit counts, and flow traces.

This project builds on two earlier labs and reuses the same environment and policies:

- [SRX-Advanced-Security-Policies](https://github.com/emadalshishani/SRX-Advanced-Security-Policies) - application-based matching and deny logging
- [SRX-Address-Books-and-Policy-Ordering](https://github.com/emadalshishani/SRX-Address-Books-and-Policy-Ordering) - address sets, nested address sets, and policy shadowing

## Project objectives

- Define a custom application that does not exist as a `junos-*` predefined application (DNS over TLS, TCP/853).
- Enforce a deny policy with that application and place it ahead of the broad permit policy.
- Verify enforcement with `match-policies`, `RT_FLOW_SESSION_DENY` logs, and policy hit counts.
- Group two custom applications (TCP/853 and UDP/853) into an application set and use the set in the policy.
- Attach a scheduler to the policy and observe the behavior before, during, and after the time window.
- Use a flow trace to inspect what the SRX does with the same traffic when the scheduler is inactive.

## Lab environment

The lab reuses the topology from the previous two labs.

| Component | Details |
| --- | --- |
| Firewall | HQ Juniper SRX (`HQ`) |
| Source zone / destination zone | `internal` -> `branch` |
| PC1 | Ubuntu, `192.168.30.2/32`, VLAN 30 |
| PC2 | `192.168.10.3`, VLAN 10 |
| Test destination | `8.8.8.8` |
| Ingress interface | `ge-0/0/0.0` |
| Egress interface | `ge-0/0/1.0` (next hop `10.10.30.2`) |
| Address objects used | `ubuntu-user-ip`, address set `VLAN30-TEST-HOSTS` |

Note: the SRX clock used by the scheduler is the local clock (`Time Source: LOCAL CLOCK`), displayed in UTC. All times in this lab are UTC.

## Topology

The topology below illustrates the lab environment used for the custom applications, application-set, and time-based policy experiments.

![SRX AddressBook-Sets & Nested-AddressBook -Advanced Policy Topology](docs/images/SRX%20AddressBook-Sets%20%26%20Nested-AddressBook%20-Advanced%20Policy%20Topology.svg)

[View the topology image](docs/images/SRX%20AddressBook-Sets%20%26%20Nested-AddressBook%20-Advanced%20Policy%20Topology.svg)

## Baseline

Before any change, the `internal` -> `branch` policy list was captured:

```
run show security policies from-zone internal to-zone branch
run show security policies hit-count from-zone internal to-zone branch
```

| Seq | Policy | Match | Action |
| --- | --- | --- | --- |
| 1 | `internal-branch_ubuntu-user-address_set_test_ping_Deny` | `HQ-SOURCE-GROUP` -> `PUBLIC-DNS-SERVERS`, `junos-ping` | deny, log |
| 2 | `internal-branch_ubuntu-user-address_set_test` | `HQ-SOURCE-GROUP` -> `PUBLIC-DNS-SERVERS`, `junos-dns-udp`, `junos-dns-tcp` | permit, log |
| 3 | `internal-branch_ubuntu-user-test` | `ubuntu-user-ip` -> any, `junos-dns-udp`, `junos-dns-tcp` | deny, log |
| 4 | `internal-branch` | any -> any, any application | permit |

Hit counts at the time of capture:

| Policy | Hit count |
| --- | --- |
| `internal-branch` | 4977 |
| `internal-branch_ubuntu-user-test` | 8821 |
| `internal-branch_ubuntu-user-address_set_test` | 760 |
| `internal-branch_ubuntu-user-address_set_test_ping_Deny` | 17 |

None of these policies match TCP/853, so DNS over TLS from the Ubuntu host was handled by the broad `internal-branch` permit.

## Experiment 1 - Custom application and deny policy

### 1.1 Custom application

```
set applications application custom-dot protocol tcp destination-port 853
```

### 1.2 Deny policy

```
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot match source-address VLAN30-TEST-HOSTS
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot match destination-address any
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot match application custom-dot
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot then deny
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot then log session-close
insert security policies from-zone internal to-zone branch policy internal-branch_deny-dot before policy internal-branch
```

The policy is inserted before the broad `internal-branch` permit. The lessons from the policy-ordering lab apply here: a specific deny placed after an any/any/any permit would never be reached.

### 1.3 Test from Ubuntu

Before the policy:

```
user@user-standardpc:~/Desktop$ nc -zv 8.8.8.8 853
Connection to 8.8.8.8 853 port [tcp/domain-s] succeeded!
```

After the policy:

```
user@user-standardpc:~/Desktop$ nc -zv 8.8.8.8 853
nc: connect to 8.8.8.8 port 853 (tcp) failed: Connection timed out
```

The result is a timeout, not "Connection refused". `then deny` silently drops the packet without sending any reply to the client.

### 1.4 Verification with match-policies

```
show security match-policies from-zone internal to-zone branch source-ip 192.168.30.2 source-port 50000 destination-ip 8.8.8.8 destination-port 853 protocol tcp
```

Note: `match-policies` requires a `source-port`. Without it the command returns `missing argument`. Any value works because the policy does not match on source port.

Relevant output:

```
Policy: internal-branch_deny-dot, action-type: deny, State: enabled, Index: 14
  Sequence number: 4
  From zone: internal, To zone: branch
  Source addresses:
    ubuntu-user-ip(global): 192.168.30.2/32
  Application: custom-dot
    IP protocol: tcp, ALG: 0, Inactivity timeout: 1800
      Destination ports: 853
```

What this shows:

- `internal-branch_deny-dot` is the policy that matches the traffic, at sequence 4 (after the three existing policies, before `internal-branch`).
- The policy references `VLAN30-TEST-HOSTS`, and the SRX resolved it down to the address object `ubuntu-user-ip`.

### 1.5 Logging: `session-init` is required for deny entries

With only `then log session-close` configured, searching the local log for the policy name returned nothing but configuration and CLI audit messages (`UI_CFG_AUDIT_*`, `UI_CMDLINE_READ_LINE`), and no `RT_FLOW_SESSION_DENY` entries. After adding `session-init`, the deny entries appeared:

```
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot then log session-init
```

```
run show log messages | match RT_FLOW_SESSION_DENY | match 853
```

```
Nov 25 23:27:23  HQ RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.168.30.2/39822->8.8.8.8/853 0x0 None 6(0) internal-branch_deny-dot internal branch UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0 No Denied by policy 17680 N/A N/A -1 N/A N/A N/A N/A N/A N/A
```

What this shows:

- `RT_FLOW_SESSION_DENY`: the SRX denied the session.
- `192.168.30.2 -> 8.8.8.8/853`: source and destination.
- `6(0)`: IP protocol 6 (TCP).
- `internal-branch_deny-dot`: the policy that denied the traffic.
- `Denied by policy`: the denial reason.

Two observations:

- The same source port (`39822`) repeats across entries. These are TCP SYN retransmissions from the same connection attempt, each denied and logged.
- The `application` field of the log line shows `None` for the custom application. The policy name, port, and protocol are the reliable evidence.

A denied packet never creates a session, so a deny policy needs `session-init` to log anything. `session-close` is useful on permit policies (bytes, duration).

Policy hit count after the test:

```
run show security policies hit-count from-zone internal to-zone branch
```

| Policy | Hit count |
| --- | --- |
| `internal-branch_deny-dot` | 19 |

## Experiment 2 - Application set (TCP and UDP 853)

DNS over TLS uses TCP/853. DNS over QUIC uses UDP/853. A second custom application and an application set cover both.

### 2.1 UDP before the change (baseline)

From Ubuntu, a single UDP datagram to port 853:

```
echo "test" | nc -u -w1 8.8.8.8 853
```

`nc -u` cannot report success or failure for UDP because there is no handshake. The SRX is the source of evidence:

```
run show security flow session destination-port 853
```

```
Session ID: 17691, Policy name: internal-branch/6, Timeout: 16, Session State: Valid
  In: 192.168.30.2/50288 --> 8.8.8.8/853;udp, ... Pkts: 1, Bytes: 33,
  Out: 8.8.8.8/853 --> 10.10.30.1/4008;udp, ... Pkts: 0, Bytes: 0,
```

Before the application set exists in the policy, UDP/853 is permitted by the broad `internal-branch` policy. `Pkts: 1, Bytes: 33` matches the single datagram sent. `Out Pkts: 0` means no reply came back. The session also shows the source NAT address `10.10.30.1` on the way out.

### 2.2 Configuration

```
set applications application custom-doq protocol udp destination-port 853
set applications application-set DNS-ENCRYPTED application custom-dot
set applications application-set DNS-ENCRYPTED application custom-doq
delete security policies from-zone internal to-zone branch policy internal-branch_deny-dot match application custom-dot
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot match application DNS-ENCRYPTED
commit
```

### 2.3 Verification with match-policies (TCP and UDP)

```
show security match-policies from-zone internal to-zone branch source-ip 192.168.30.2 source-port 50000 destination-ip 8.8.8.8 destination-port 853 protocol tcp
show security match-policies from-zone internal to-zone branch source-ip 192.168.30.2 source-port 50000 destination-ip 8.8.8.8 destination-port 853 protocol udp
```

Both commands returned the same policy:

```
Policy: internal-branch_deny-dot, action-type: deny, State: enabled, Index: 14
  Sequence number: 4
  Application: DNS-ENCRYPTED
    IP protocol: tcp, ALG: 0, Inactivity timeout: 1800
      Destination ports: 853
    IP protocol: udp, ALG: 0, Inactivity timeout: 60
      Destination ports: 853
  Session log: at-create, at-close
```

The SRX expanded the application set into its two members, TCP/853 and UDP/853.

### 2.4 Live UDP test after the change

Ubuntu:

```
echo "test" | nc -u -w1 8.8.8.8 853
```

SRX:

```
run show log messages | match RT_FLOW_SESSION_DENY | match 853
```

```
Nov 26 00:06:04  HQ RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.168.30.2/38149->8.8.8.8/853 0x0 None 17(0) internal-branch_deny-dot internal branch UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0 No Denied by policy 17711 N/A N/A -1 N/A N/A N/A N/A N/A N/A
```

`17(0)` is IP protocol 17 (UDP). Additional evidence:

- The hit count of `internal-branch_deny-dot` increased from 19 to 20 (one datagram, no retransmission as with TCP).
- The hit count of `internal-branch` stayed at 4979 between the capture before and after the UDP test, so the UDP/853 traffic no longer passes through the broad permit.
- `show security flow session destination-port 853` returned `Total sessions: 0`.

## Experiment 3 - Scheduler

The scheduler limits when the policy is active. When the scheduler is inactive, the SRX skips the policy and the traffic continues to the next matching policy.

### 3.1 Clock check

```
run show system uptime
```

```
Current time: 2026-11-26 00:06:28 UTC
Time Source:  LOCAL CLOCK
```

The scheduler uses the device clock, so the time window was set from the SRX time, not the time of the PC.

### 3.2 Configuration

```
set schedulers scheduler DOT-BLOCK-WINDOW daily start-time 00:30:00 stop-time 00:35:00
set security policies from-zone internal to-zone branch policy internal-branch_deny-dot scheduler-name DOT-BLOCK-WINDOW
commit
```

### 3.3 Results

From Ubuntu, in three phases:

```
nc -zv 8.8.8.8 853
```

| Phase | Scheduler state | Ubuntu result |
| --- | --- | --- |
| Before the window | inactive | `Connection to 8.8.8.8 853 port [tcp/domain-s] succeeded!` |
| During the window | active | `nc: connect to 8.8.8.8 port 853 (tcp) failed: Connection timed out` |
| After the window | inactive | `Connection to 8.8.8.8 853 port [tcp/domain-s] succeeded!` |

### 3.4 Scheduler state during the window

```
run show schedulers
```

```
Scheduler name: DOT-BLOCK-WINDOW, State: active
  Next deactivation: Thu Nov 26 00:35:00 2026
```

```
run show security policies from-zone internal to-zone branch policy-name internal-branch_deny-dot
```

```
Policy: internal-branch_deny-dot, State: enabled, Index: 14, Sequence number: 4
  Source addresses: VLAN30-TEST-HOSTS
  Destination addresses: any
  Applications: DNS-ENCRYPTED
  Action: deny, log, scheduled
```

The policy shows `scheduled`, and the scheduler name and state come from `show schedulers`.

### 3.5 Deny logs during the window

```
Nov 26 00:30:25  HQ RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.168.30.2/44420->8.8.8.8/853 0x0 None 6(0) internal-branch_deny-dot internal branch UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0 No Denied by policy 17799 N/A N/A -1 N/A N/A N/A N/A N/A N/A
...
Nov 26 00:31:01  HQ RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.168.30.2/44420->8.8.8.8/853 0x0 None 6(0) internal-branch_deny-dot internal branch UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0 No Denied by policy 17808 N/A N/A -1 N/A N/A N/A N/A N/A N/A
```

Entries span `00:30:25` to `00:31:01`, inside the `00:30:00` - `00:35:00` window, and all show `internal-branch_deny-dot`. During this time:

```
run show security flow session destination-port 853
Total sessions: 0
```

### 3.6 Outside the window - flow trace

After the window, `show security flow session` was empty even though the traffic was now allowed. To see what the SRX does, a flow trace was used (scheduler state: inactive, time `00:51 UTC`).

```
run monitor security flow file ubuntu_traffic size 5m
run monitor security flow filter destination-port 853 protocol tcp source-prefix 192.168.30.2 destination-prefix 8.8.8.8 filter1
run monitor security flow start
run monitor security flow stop
run show log ubuntu_traffic
```

Key lines from the trace:

```
ge-0/0/0.0:192.168.30.2/56618->8.8.8.8/853, tcp, flag 2 syn
no session found, start first path.
routed (x_dst_ip 8.8.8.8) from internal (ge-0/0/0.0 in 0) to ge-0/0/1.0, Next-hop: 10.10.30.2
permitted by policy internal-branch(6)
packet passed, Permitted by policy.
Session (id:17829) created for first pak 1002
flow_proc_tcp_fin: TCP flag = 17
jsf sess close notify
flow_ipv4_del_flow: sess 17829
```

What this shows:

- With the scheduler inactive, the SYN was permitted by `internal-branch(6)`; `internal-branch_deny-dot` was not applied.
- A session was created and removed within a couple of seconds: created at `00:51:37.98`, FIN from Ubuntu at `00:51:38.05`, deleted at `00:51:40.34`. `nc -z` closes the connection immediately, which is why `show security flow session` was empty by the time the command was typed.
- Source NAT was applied on the way out (`192.168.30.2/56618 -> 10.10.30.1/28727`).

## Evidence summary

| Test | Application | Condition | Observed result | SRX evidence |
| --- | --- | --- | --- | --- |
| DoT, TCP/853 | `custom-dot` | policy active, no scheduler | connection timed out | `RT_FLOW_SESSION_DENY`, protocol `6(0)`, `match-policies` |
| DoE, UDP/853 | `DNS-ENCRYPTED` | policy active, no scheduler | datagram dropped | `RT_FLOW_SESSION_DENY`, protocol `17(0)`, hit count 19 -> 20, no session |
| TCP/853 | `DNS-ENCRYPTED` | scheduler inactive (before window) | connection succeeded | - |
| TCP/853 | `DNS-ENCRYPTED` | scheduler active | connection timed out | `RT_FLOW_SESSION_DENY` from `00:30:25` to `00:31:01`, `Total sessions: 0` |
| TCP/853 | `DNS-ENCRYPTED` | scheduler inactive (after window) | connection succeeded | flow trace: `permitted by policy internal-branch(6)` |

Note: the exact clock times of the Ubuntu "before" and "after" runs were not recorded. The inactive state outside the window is independently confirmed by the flow trace at `00:51 UTC`.

## Verification commands

```
show security match-policies from-zone internal to-zone branch source-ip <src> source-port <port> destination-ip <dst> destination-port <port> protocol <tcp|udp>
run show security policies from-zone internal to-zone branch policy-name <name>
run show security policies hit-count from-zone internal to-zone branch
run show security flow session destination-port 853
run show log messages | match RT_FLOW_SESSION_DENY | match 853
run show schedulers
run show system uptime
```

## Key takeaways

- A custom application defines a protocol and port the SRX does not know by default, and it is referenced in a policy like a predefined application.
- An application set groups several applications (here TCP/853 and UDP/853) so the policy stays short, and `match-policies` expands the set into its members.
- A deny policy needs `then log session-init` to produce `RT_FLOW_SESSION_DENY` entries; `session-close` alone produced no deny log.
- `then deny` drops silently, so the client sees a timeout rather than a refusal.
- `match-policies` requires a source port, and it is the quickest way to prove which policy matches a flow before sending traffic.
- UDP cannot be tested from the client with `nc` (no handshake); the SRX flow session, log, and hit count are the evidence.
- Short-lived TCP sessions (such as `nc -z`) are gone before a `show security flow session` can catch them; a flow trace shows the policy decision directly.
- A scheduler uses the device clock. When it is inactive, the policy is skipped and the traffic falls through to the next matching policy.
- A `daily` scheduler repeats every day; remove it after the lab or document that it is still active.

## Cleanup (optional)

A `daily` window keeps blocking TCP/UDP 853 for the Ubuntu host every day between `00:30` and `00:35`. To remove it:

```
delete security policies from-zone internal to-zone branch policy internal-branch_deny-dot scheduler-name
delete schedulers scheduler DOT-BLOCK-WINDOW
commit
```

The flow trace file can be removed with:

```
run monitor security flow stop
run file delete /var/log/ubuntu_traffic
```

## Repository structure

```
SRX-Custom-Applications-and-Schedulers/
├── README.md
└── docs/
    └── images/
```

## Related labs

- [SRX-Advanced-Security-Policies](https://github.com/emadalshishani/SRX-Advanced-Security-Policies) - created the Ubuntu DNS deny policy and the application-based matching approach used here.
- [SRX-Address-Books-and-Policy-Ordering](https://github.com/emadalshishani/SRX-Address-Books-and-Policy-Ordering) - created the address sets (`VLAN30-TEST-HOSTS`, `HQ-SOURCE-GROUP`) and demonstrated policy shadowing.

## Further experiments

Additional topics will be added only after they have been configured, tested, and verified. Candidates include `then reject` compared with `then deny`, scheduler behavior on existing sessions, and unused-policy detection with hit counts.