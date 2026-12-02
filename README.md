<p align="center">
  <!-- LOGO: drop your own logo at assets/logo.png (or adjust the path) -->
  <img src="assets/logo.png" alt="ChainStrike Logo" width="220">
</p>

<h1 align="center">ChainStrike</h1>

<p align="center">
  <b>A Qt-based desktop tool for disassembling PE binaries and building ROP chains.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-C%2B%2B-00599C?logo=cplusplus&logoColor=white" alt="C++">
  <img src="https://img.shields.io/badge/GUI-Qt%206-41CD52?logo=qt&logoColor=white" alt="Qt 6">
  <img src="https://img.shields.io/badge/Disassembler-Capstone-orange" alt="Capstone">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License">
  <img src="https://img.shields.io/badge/Status-in%20development-yellow" alt="Status">
</p>

---

## 📖 What is ChainStrike?

ChainStrike is a Windows desktop application built with **Qt** that helps with **binary exploitation / ROP (Return-Oriented Programming) research**. It loads a PE (`.exe`) file, parses its headers, disassembles the `.text` section with **Capstone**, and automatically scans the disassembly for usable **`pop <reg>; ret`** gadgets — the building blocks of a classic ROP chain.

This repository is the **"Public Release"** of ChainStrike (as labeled in the app's own window title) — a free, open-source core version.

On top of that, it provides a simple workflow to turn found gadgets into named **"routes"**: you pick a register, a target value, and ChainStrike links it to the matching gadget address, so you can start assembling a chain without digging through raw disassembly by hand.

> ⚠️ **Note:** This project is under active development. The interface and feature set are still changing.

---

## 🧩 What's currently in this repository

| File / Folder       | Purpose                                                                 |
| -------------------- | ------------------------------------------------------------------------ |
| `main.cpp`           | Application entry point                                                 |
| `mainwindow.cpp/.h`  | Core application logic (UI wiring, PE parsing, disassembly, gadgets)    |
| `mainwindow.ui`      | Main window layout (Qt Designer)                                        |
| `ChainStrike.pro`    | Qt project file used to build the project                               |
| `capstone`           | Capstone disassembly engine                                              |
| `LICENSE`            | MIT license                                                              |

Built with **Qt 6**, **MSVC 2022 (64-bit)**, and the **Capstone** disassembly engine, targeting **x86-64 PE binaries**.

### Current features

- 📂 **Choose Binary** — pick any `.exe` file through a file dialog.
- 🔍 **Parse & validate the PE format** — checks the DOS header, PE header and `.text` section before touching the file further.
- ⚙️ **Disassemble the `.text` section** with Capstone (x86, 64-bit mode) and display it instruction by instruction in the **Disassembly** panel.
- 🧷 **Automatic gadget hunting** — scans the disassembly for `pop <reg>; ret` sequences and lists every gadget it finds (address + instruction) in the **Chains found** panel.
- 🧭 **New Route** — name a route, pick a register (`rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`–`r11`), give it a target value, and ChainStrike links it to a matching gadget address. Routes show up in the **Routes Created** panel.
- 🧪 **Try Exploit** — a button reserved for running/testing an assembled chain (wiring to the chain logic is still in progress, see below).
- 📝 **Exploit-Window** — a built-in text area pre-filled with a small Python/`pwntools`-style starting snippet (`struct.pack('<Q', x)` helper) to script the exploit around your chain.
- 🖥️ **Dark, panel-based UI** with a fixed sidebar (Choose Binary / New Route / Try Exploit) and dedicated panels for Routes Created, Disassembly, Logs, Exploit-Window and Chains found.

---

## 🚧 What's being worked on right now

- Wiring up the **"Try Exploit"** button and the **Chains found** panel to actually turn a selected route into runnable exploit code (currently a TODO in the code).
- Expanding gadget detection beyond simple `pop; ret` pairs (e.g. longer/more complex gadget chains).
- Hardening the PE-parsing logic (more file-format edge cases, better error handling).
- General UI polish and cleanup of the project structure (e.g. removing build artifacts from version control).

---

## 💎 Open Source vs. Full Version

| | **This repository** | **Full ChainStrike** |
| --- | :---: | :---: |
| Source code visible | ✅ | ❌ |
| Free | ✅ | ❌ |
| Core features (load, disassemble, basic gadgets) | ✅ | ✅ |
| Full feature set | ❌ | ✅ |
| Hosted & maintained | ❌ | ✅ |

**The full version of ChainStrike is hosted and sold on my website:**

👉 **[YOUR-WEBSITE-HERE.com](https://YOUR-WEBSITE-HERE.com)**

Buying it directly supports continued development of the project. 💙

---

## 🛠️ Building it yourself

### Requirements

- Qt 6 (including Qt Creator)
- MSVC 2022 (64-bit) or another compatible C++ compiler
- Capstone (included in this repo)

### Steps

```bash
git clone https://github.com/KernelPhantom-010/ChainStrike.git
cd ChainStrike
```

1. Open `ChainStrike.pro` in **Qt Creator**.
2. Select a matching kit (e.g. *Desktop Qt 6 MSVC2022 64bit*).
3. Build and run ▶️.

---

## ⚖️ Responsible use

ChainStrike is a tool for **learning, research, CTFs, and authorized security testing**. Only use it against binaries and systems you own or have explicit permission to test. The author is not responsible for misuse.

---

## 🤝 Contributing

Found a bug or have an idea? Open an [issue](https://github.com/KernelPhantom-010/ChainStrike/issues) or submit a pull request.

---

## 📄 License

Code in this repository is licensed under the **MIT License** — see [LICENSE](LICENSE).
The full, hosted version of the tool is governed by separate terms on the website.

---

<p align="center">
  Made with ☕ and C++ by <b>Fabio Baensch</b>
</p>
