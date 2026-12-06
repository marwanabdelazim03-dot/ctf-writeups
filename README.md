# CTF Write-ups

A collection of my CTF and security-lab write-ups, organized by the platform each challenge was actually solved on.

## Index

| Lab | Category | Difficulty | Platform |
|---|---|---|---|
| [notepad](CyLab/notepad-web-hard/) | Web Exploitation | Hard | [CyLab](CyLab/) |

## Structure

```
ctf-writeups/
├── README.md              ← this file — index of every write-up
├── CyLab/
│   ├── README.md          ← index of CyLab write-ups
│   └── notepad-web-hard/
│       ├── README.md      ← full write-up
│       └── screenshots/
└── <platform>/
    ├── README.md
    └── <lab-name>-<category>-<difficulty>/
        ├── README.md
        └── screenshots/
```

Each lab's folder is named `<lab>-<category>-<difficulty>` (e.g. `notepad-web-hard`), and sits under the platform that actually hosted it — not necessarily the platform that originally authored the challenge.
