+++
title = 'Sphinx'
date = 2026-10-11T11:33:23+10:00
draft = false
+++
В этой статье показана настройка лаборатории для исследования вредоносного ПО с использованием KVM. Так же, как и VirtualBox или VMWare, KVM через Spice предлагает гостевые дополнения, позволяющие переносить образцы ПО с хост-компьютера на виртуальные машины. В отличие от VirtualBox или VMWare, KVM позволяет модифицировать код QEMU, что в свою очередь позволяет создавать более скрытные машины для запуска вредоносного ПО.

# Infection chain

{{< mermaid >}}
  graph TD
	0("[BigTitsRoundAsses] 17.12.14 - Jazmyn [1080p].scr")
	1("%TEMP%\Che.mp3 (AutoIt Interpreter)")
	2("%TEMP%\Quella.mp3 (Batch Script)")
	3("%TEMP%\Travolage.mp3 (AutoIt Loader or CipherIT)")
	4("cmd /c cmd < Quella.mp3 & ping -n 5 localhost")
	5("%WINDOWS%\Microsoft.NET\Framework\v4.0.30319\jsc.exe (Redline Stealer)")
	 0 -->|writes| 1
	 0 -->|writes| 2
	 0 -->|writes| 3
     0 -->|executes| 4
     4 -->|executes| 2
     2 -->|executes| 1
     1 -->|executes| 3
     3 -->|process hollowing| 5
{{< /mermaid >}}
*Figure 1. Redline Stealer Infection Chain*