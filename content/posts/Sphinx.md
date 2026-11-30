+++
title = 'Analyzing Sphinx Zbot'
date = 2026-10-11T11:33:23+10:00
draft = false
+++
While Sphinx Zbot is definitely showing its age, dissecting an old-school sample from 2015 like this is one of the best sandboxes for anyone getting into malware analysis. Without modern headaches like heavy obfuscation or complex runtimes getting in the way, you get a clean, unobstructed look at raw WinAPI fundamentals, inter-process communication, classic cryptography, and low-level hooking. 

![main](/sphinx.webp)
# NSIS Installer
```
07ff5290bca33bcd25f479f468f9a0c0371b3aac25dc5bb846b55ba60ca658ed/
├── $PLUGINSDIR
│   └── System.dll
├── IdolConservancyCapstan
├── [NSIS].nsi
├── sirrah.dll
└── support_female.png
```

# Infection chain

```
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │                NSIS Installer                 │
                                                                        │               (Original Sample)               │
                                                                        └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ calls export
                                                                          ∨
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │            sirrah.dll -> chimney()            │
                                                                        └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ unpacks
                                                                          ∨
┌────────────────────────────────────────────────┐                      ┌───────────────────────────────────────────────┐
│       \C:\Windows\SysWOw64\explorer.exe        │                      │                                               │
│                    (Polipo)                    │  process hollowing   │                NSIS Installer                 │
│ -command line: socksParentProxy=localhost:9050 │ <─────────────────── │                (child process)                │
└────────────────────────────────────────────────┘                      └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ process hollowing
                                                                          ∨
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │ C:\Windows\SysWOw64\explorer.exe\explorer.exe │
                                                                        │                     (Tor)                     │
                                                                        └───────────────────────────────────────────────┘

```
  
*Figure 1. Zeus Sphinx Infection Chain*