# CyberDefenders: JetBrains Lab Writeup

| | |
|---|---|
| **Category** | Network Forensics |
| **Difficulty** | Easy |
| **Tactics** | Initial Access, Execution, Persistence, Privilege Escalation, Command and Control, Impact |
| **Tools** | Wireshark |
| **Author** | Marwan |

## Scenario
An attacker exploited a vulnerability in a web server, uploaded web shells, took control of the system and used it for further malicious activity. The goal is to rebuild the attack from a PCAP.

## Environment (observed in the PCAP)
| Item | Value |
|---|---|
| Capture | 33,279 packets |
| Application | JetBrains TeamCity, build 147512 |
| Public address | `3.71.79.4:8111` (HTTP) |
| Internal addresses | `172.31.25.119` (host), `172.17.0.2` (likely a Docker container) |

Many HTTP packets appear twice, once for each internal address.

## Methodology
1. **Overview:** `Statistics > Protocol Hierarchy` and `Statistics > Conversations`
2. **Web traffic:** filter `http.request`
3. **Uploads and commands:** filter `http.request.method == "POST"`, then `Follow > HTTP Stream`
4. **Commands:** read the `cmd` values under `HTML Form URL Encoded`

## Investigation
### Q1: What is the attacker's IP address?
**Approach:** Excluded `197.32.146.131` (appears to be normal admin browsing) and reviewed the remaining HTTP requests for suspicious paths.

**Filter:**
```
http.request && ip.src != 197.32.146.131
```

**Evidence** (all from the same source):
- Packets 24701-24761: requests shaped like `/hax?jsp=/app/rest/...;.jsp`, targeting the REST API (users, tokens, system properties).
- Packet 24825: ZIP upload to `/admin/pluginUpload.html`.
- Packet 25572 onwards: POST requests to `/plugins/NSt8bHTg/NSt8bHTg.jsp`.

![Q1](images/01-attacker-requests.png)

**Explanation:** One source sends the `;.jsp` paths, then uploads a plugin and talks to it, which separates it from normal browsing.

<details>
<summary><b>Answer</b></summary>

`23.158.56.196`

</details>

### Q2: Which version of the web server service is running?
**Approach:** The attacker queried the server info endpoint, so I read the server's response.

**Filter:**
```
http.request.uri contains "/app/rest/server;.jsp"
```
Then `Follow > HTTP Stream` (tcp.stream 364).

**Evidence:** The request carries no cookie or `Authorization` header, yet the server returned `200` with `version="2023.11.3 (build 147512)"`.

![Q2](images/02-server-version.png)

**Explanation:** The server's XML response states its version and build number, so it can be checked for known vulnerabilities.

<details>
<summary><b>Answer</b></summary>

`2023.11.3`

</details>

### Q3: Which CVE did the attacker exploit?
**Approach:** Searched for authentication bypass vulnerabilities in TeamCity `2023.11.3` and matched them against the observed requests.

**Evidence:** The `/hax?jsp=/app/rest/...;.jsp` requests reached the REST API and created an admin user without authentication.

**Explanation:** It is an alternate-path authentication bypass (CWE-288, CVSS 9.8). The companion path traversal flaw reaches only a limited set of endpoints, so it does not match this activity.

<details>
<summary><b>Answer</b></summary>

[CVE-2024-27198](https://nvd.nist.gov/vuln/detail/cve-2024-27198)

</details>

### Q4: Which credentials did the attacker use?
**Approach:** Searched for Basic authentication headers (`http.authbasic`, and `frame matches "(?i)authorization: basic"`), then reviewed the account creation request.

**Evidence:** tcp.stream 364, `POST /hax?jsp=/app/rest/users;.jsp` creates `c91oyemw` with role `SYSTEM_ADMIN`; the password is sent in cleartext JSON.

![Q4](images/03-admin-account-created.png)

**Explanation:** The account is created through the bypass, and its password travels in cleartext. The lab question refers to HTTP Basic authentication, but my searches did not locate a Basic header; the later attacker requests I inspected use a `Bearer` token.

<details>
<summary><b>Answer</b></summary>

`c91oyemw:CL5v******` (password partly masked)

</details>

### Q5: What is the name of the web shell file the attacker uploaded?
**Approach:** Inspected the plugin upload request in tcp.stream 364 and searched for `filename=`.

**Evidence:** Packet 24825, `POST /admin/pluginUpload.html` (multipart, `Bearer` token) with `filename="NSt8bHTg.zip"`.

![Q5](images/04-plugin-upload.png)

**Explanation:** The web shell is delivered as a plugin archive, and later commands go to the `.jsp` inside it. Before the upload, the attacker read the system properties, which show Linux and `user.name=root`.

<details>
<summary><b>Answer</b></summary>

`NSt8bHTg.zip`

</details>

### Q6: When did the attacker execute the first command via the web shell?
**Approach:** Took the first POST to the uploaded `.jsp` and read its arrival time.

**Filter:**
```
frame.number == 25572
```

**Evidence:** `UTC Arrival Time: Jun 30, 2024 08:03:57.620161`, request body `cmd=ls`.

![Q6](images/05-first-command.png)

**Explanation:** The first POST to the uploaded `.jsp` is the first command, and its arrival time gives the answer.

<details>
<summary><b>Answer</b></summary>

`2024-06-30 08:03` (UTC)

</details>

### Q7: What new username and password did the attacker write to the credentials file?
**Approach:** Reviewed the `cmd` values sent to the web shell and looked for file writes.

**Filter:**
```
frame.number == 31124
```

**Evidence:**
```
bash -c 'echo "username:a1l4m,password:youarecompromised" > /tmp/Creds.txt'
```

![Q7](images/06-creds-overwrite.png)

**Explanation:** The command overwrites the credentials file with new values, which is data manipulation on the server.

<details>
<summary><b>Answer</b></summary>

`a1l4m:youarecompromised`

</details>

### Q8: Which MITRE ATT&CK sub-technique describes the file write?
**Approach:** Compared the three Data Manipulation sub-techniques against the command in Q7.

**Evidence:** Packet 31124 writes to a file on disk, `/tmp/Creds.txt`.

**Explanation:** The data was changed while stored on disk, not in transit (`.002`) or at runtime (`.003`).

<details>
<summary><b>Answer</b></summary>

[T1565.001](https://attack.mitre.org/techniques/T1565/001/) Stored Data Manipulation

</details>

### Q9: Which docker command gave the attacker access to the host filesystem?
**Approach:** Filtered web shell commands containing `docker` and compared the three attempts.

**Filter:**
```
urlencoded-form.value contains "docker"
```

**Evidence:**

| Packet | Command | Purpose |
|---|---|---|
| 32002 | `docker run --rm -it --privileged ubuntu` | Privileged container |
| 32112 | `docker run --rm -it -v /:/host ubuntu chroot /host` | Mount host root and chroot into it |
| 32138 | `docker run -v /var/run/docker.sock:/var/run/docker.sock -it ubuntu` | Expose the Docker socket to a container |

Packet 32112 (the URL-encoded `cmd` is visible in the byte view):

![Q9](images/07-docker-host-mount.png)

**Explanation:** Mounting the host root and running `chroot` into it aims at full host access. I did not inspect the server responses, so success is not confirmed.

<details>
<summary><b>Answer</b></summary>

`docker run --rm -it -v /:/host ubuntu chroot /host`

</details>

## Executive Summary
On 30 June 2024, `23.158.56.196` exploited CVE-2024-27198 on a TeamCity `2023.11.3` server to create a `SYSTEM_ADMIN` account without authentication. The attacker then uploaded a malicious plugin (`NSt8bHTg.zip`), ran commands through its web shell, overwrote `/tmp/Creds.txt` and issued Docker commands aimed at taking over the host.

## Attack Timeline
| Time (UTC, 30 Jun 2024, approx.) | Event | Evidence (packet no.) |
|---|---|---|
| 08:01:34-08:01:36 | Login requests to `/loginSubmit.html` | 24491, 24506 |
| 08:02:49 | Server version read; admin user `c91oyemw` created | 24701, 24721 |
| 08:02:49 | Access token requested for user id 2 | 24733 |
| 08:02:51 | System properties requested | 24760 |
| 08:03:06 | ZIP plugin uploaded | 24825 |
| 08:03:08 | POST to `/admin/plugins.html` | 25370 |
| 08:03:57 | First web shell command (`cmd=ls`) | 25572 |
| 08:13:56 | `/tmp/Creds.txt` overwritten | 31124 |
| 08:19:14 | Privileged container command | 32002 |
| 08:19:40 | Host mount and `chroot` command | 32112 |
| 08:19:49 | Docker socket mount command | 32138 |

## Indicators of Compromise
| Type | Value | Context |
|---|---|---|
| IP | `23.158.56.196` | Attacker source |
| URI | `/hax?jsp=...;.jsp` | Suspected auth bypass |
| URI | `/plugins/NSt8bHTg/NSt8bHTg.jsp` | Suspected web shell |
| File | `/tmp/Creds.txt` | Overwritten by attacker |
| File | `NSt8bHTg.zip` | Uploaded plugin containing the web shell |
| User account | `c91oyemw` | Created by attacker (`SYSTEM_ADMIN`) |

## MITRE ATT&CK Mapping
| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1190 Exploit Public-Facing Application | CVE-2024-27198 requests (packets 24701-24733) |
| Persistence | T1505.003 Web Shell | `NSt8bHTg.jsp` (packet 24825 onwards) |
| Execution | T1059.004 Unix Shell | `bash -c` through the web shell (packet 31124) |
| Persistence | T1136.001 Create Account: Local Account | `c91oyemw` created (tcp.stream 364) |
| Privilege Escalation | T1611 Escape to Host (attempted) | Docker commands (packets 32002-32138) |
| Impact | T1565.001 Stored Data Manipulation | `/tmp/Creds.txt` overwritten (packet 31124) |
| Command and Control | T1071.001 Web Protocols | Commands over HTTP POST (packet 25572 onwards) |

## Recommendations
- Upgrade TeamCity to `2023.11.4` or later.
- Alert on requests containing `?jsp=` together with `;.jsp`.
- Remove unknown users, access tokens and plugins, and treat the server as compromised.
- Do not run TeamCity as `root`, and do not give its container access to Docker.

## Lessons Learned
- A version number plus an unusual URI pattern is often enough to identify the exploited CVE.
- Excluding known normal traffic makes the attacker stand out quickly.
- A request shows what was attempted; the response is needed to prove it succeeded.
