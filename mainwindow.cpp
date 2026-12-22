#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <algorithm>
#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QString>
#include <QListView>
#include <QStringListModel>
#include <capstone/capstone.h>
#include <QRandomGenerator>
#include <functional>
#include <QRegularExpression>
#include <QSet>
#include <QFile>
#include <QFileInfo>
#include <QThread>
#include <QProcess>
#include <QDateTime>
#include <QDir>
#include <QMenu>
#include <QAction>
#include <QStatusBar>

QString log_beg = "[CNSE_LOG] ";

static QString generateDeBruijn(int k, int n)
{
    QString alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::vector<int> a(k * n, 0);
    QString sequence;
    std::function<void(int, int)> db = [&](int t, int p) {
        if (t > n) {
            if (n % p == 0) {
                for (int j = 1; j <= p; ++j)
                    sequence.append(alphabet.at(a[j]));
            }
        } else {
            a[t] = a[t - p];
            db(t + 1, p);
            for (int j = a[t - p] + 1; j < k; ++j) {
                a[t] = j;
                db(t + 1, t);
            }
        }
    };
    db(1, 1);
    return sequence;
}

static QString firstOperand(const QString& opStr)
{
    int comma = opStr.indexOf(',');
    return (comma == -1 ? opStr : opStr.left(comma)).trimmed();
}

static QString secondOperand(const QString& opStr)
{
    int comma = opStr.indexOf(',');
    if (comma == -1) return QString();
    return opStr.mid(comma + 1).trimmed();
}

static bool operandHasMemory(const QString& op)
{
    return op.contains('[') || op.contains(']');
}

static QString registerFromOperand(const QString& op)
{
    QString t = op.trimmed().toLower();
    static const QStringList regs = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"
    };
    for (const QString& r : regs) {
        if (t == r) return r;
        if (t.startsWith(r + " ") || t.startsWith(r + "+") || t.startsWith(r + "-") ||
            t.startsWith(r + "*") || t.startsWith(r + "]")) return r;
    }
    return QString();
}

static bool isSimpleGadgetInsn(const QString& mnemonic)
{
    QString m = mnemonic.toLower();
    static const QSet<QString> allowed = {
        "pop", "push", "leave", "ret", "nop", "add", "sub", "mov", "movabs",
        "xchg", "xor", "and", "or", "inc", "dec", "lea", "syscall", "call",
        "not", "neg", "shl", "shr", "sar", "sal", "rol", "ror", "endbr64",
        "bswap", "cdqe", "cqo"
    };
    return allowed.contains(m);
}

struct InstructionInfo {
    quint64 address;
    QString mnemonic;
    QString opStr;
};

static bool classifyGadget(const QVector<InstructionInfo>& seq, int start, int retIdx,
                           QString& type, QString& regName)
{
    if (retIdx <= start) return false;
    if (seq[retIdx].mnemonic.compare("ret", Qt::CaseInsensitive) != 0) return false;

    const InstructionInfo& before = seq[retIdx - 1];
    QString m = before.mnemonic.toLower();
    QString first = firstOperand(before.opStr);
    QString second = secondOperand(before.opStr);
    QString firstReg = registerFromOperand(first);
    QString secondReg = registerFromOperand(second);

    int popCount = 0;
    for (int k = start; k < retIdx; ++k)
        if (seq[k].mnemonic.compare("pop", Qt::CaseInsensitive) == 0) ++popCount;

    if (m == "pop") {
        type = popCount > 1 ? "multi-pop-ret" : "pop-ret";
        if (firstReg == "rsp" || firstReg == "esp") type = "stack-pivot-ret";
        regName = firstReg;
        return !regName.isEmpty();
    }
    if (m == "leave") { type = "leave-ret"; regName = "rbp"; return true; }
    if (m == "syscall") { type = "syscall-ret"; regName = "rax"; return true; }
    if ((m == "add" || m == "sub") && (firstReg == "rsp" || firstReg == "esp")) {
        type = "stack-adjust-ret"; regName = firstReg; return true;
    }
    if ((m == "xchg" || m == "mov") &&
        (firstReg == "rsp" || firstReg == "esp" || secondReg == "rsp" || secondReg == "esp")) {
        type = "stack-pivot-ret";
        regName = firstReg.isEmpty() ? secondReg : firstReg;
        return true;
    }
    if (m == "mov") {
        bool dstMem = operandHasMemory(first);
        bool srcMem = operandHasMemory(second);
        if (dstMem && !srcMem) { type = "write-what-where-ret"; regName = secondReg; return true; }
        if (!dstMem && srcMem) { type = "read-memory-ret"; regName = firstReg; return true; }
        if (!firstReg.isEmpty() && !second.isEmpty()) { type = "mov-reg-ret"; regName = firstReg; return true; }
    }
    if (m == "xor" && !firstReg.isEmpty() && firstReg == secondReg) {
        type = "zero-reg-ret"; regName = firstReg; return true;
    }
    if (m == "push" && !firstReg.isEmpty()) { type = "push-ret"; regName = firstReg; return true; }
    if (m == "call" && (!firstReg.isEmpty() || operandHasMemory(first))) {
        type = "call-ret"; regName = firstReg; return true;
    }
    if ((m == "add" || m == "sub" || m == "and" || m == "or" ||
         m == "inc" || m == "dec" || m == "lea") && !firstReg.isEmpty()) {
        type = "arith-ret"; regName = firstReg; return true;
    }
    return false;
}

static DisasmResult performDisassembly(const QString& filePath, int displayedDisasmCount)
{
    DisasmResult r;

    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        r.error = "Couldn't open file for reading.";
        return r;
    }
    qint64 fileSize = file.size();
    if (fileSize <= 0) { r.error = "Empty file."; return r; }
    if (fileSize > 500LL * 1024 * 1024) {
        r.error = "File too large (limit 500 MB).";
        return r;
    }
    if (fileSize < static_cast<qint64>(sizeof(IMAGE_DOS_HEADER))) {
        r.error = "Invalid file: too small.";
        return r;
    }

    const uchar* mapped = file.map(0, fileSize);
    if (!mapped) { r.error = "Could not memory-map file."; return r; }
    const uchar* base = mapped;

    auto dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        r.error = "Invalid DOS signature.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }
    if (dosHeader->e_lfanew < 0 ||
        static_cast<qint64>(dosHeader->e_lfanew) > fileSize - static_cast<qint64>(sizeof(IMAGE_NT_HEADERS64))) {
        r.error = "Invalid PE header offset.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }
    auto ntHeader = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dosHeader->e_lfanew);
    if (ntHeader->Signature != IMAGE_NT_SIGNATURE) {
        r.error = "Invalid PE signature.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }
    if (ntHeader->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        r.error = "Only 64-bit PE files are supported.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }

    auto section = IMAGE_FIRST_SECTION(ntHeader);
    const IMAGE_SECTION_HEADER* textSection = nullptr;
    for (int i = 0; i < ntHeader->FileHeader.NumberOfSections; ++i, ++section) {
        if (strncmp(reinterpret_cast<const char*>(section->Name), ".text", IMAGE_SIZEOF_SHORT_NAME) == 0) {
            textSection = section;
            break;
        }
    }
    if (!textSection) {
        r.error = "No .text section found.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }

    quint64 imageBase = ntHeader->OptionalHeader.ImageBase;
    quint64 textVA = imageBase + textSection->VirtualAddress;
    if (textSection->PointerToRawData > static_cast<DWORD>(fileSize) ||
        static_cast<quint64>(textSection->PointerToRawData) + textSection->SizeOfRawData > static_cast<quint64>(fileSize)) {
        r.error = ".text section lies outside the file.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }

    const uint8_t* code = base + textSection->PointerToRawData;
    size_t codeSize = textSection->SizeOfRawData;
    r.logMessages.append("File size: " + QString::number(fileSize) + " bytes");
    r.logMessages.append(".text section: " + QString::number(codeSize) + " bytes");
    r.logMessages.append("ImageBase: 0x" + QString::number(imageBase, 16));

    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        r.error = "Could not open Capstone handle.";
        file.unmap(const_cast<uchar*>(mapped));
        return r;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);

    const size_t CHUNK = 4 * 1024 * 1024;
    const int MAX_GADGET_LEN = 5;
    const size_t CARRY = 32;
    const qsizetype MAX_GADGETS = 500000;

    QSet<QString> seenGadgets;
    QVector<InstructionInfo> carried;
    const qsizetype displayedLimit = static_cast<qsizetype>(displayedDisasmCount);

    for (size_t chunkStart = 0; chunkStart < codeSize; chunkStart += CHUNK) {
        size_t chunkEnd = std::min(chunkStart + CHUNK, codeSize);
        size_t bufferEnd = std::min(chunkEnd + CARRY, codeSize);
        size_t bufferSize = bufferEnd - chunkStart;

        cs_insn* ins = nullptr;
        size_t count = cs_disasm(handle, code + chunkStart, bufferSize,
                                 textVA + chunkStart, 0, &ins);
        if (count == 0) continue;

        QVector<InstructionInfo> chunkIns;
        chunkIns.reserve(static_cast<int>(count));

        for (size_t j = 0; j < count; ++j) {
            quint64 addr = ins[j].address;
            if (addr < textVA + chunkStart) continue;
            if (addr >= textVA + chunkEnd) break;
            InstructionInfo info;
            info.address = addr;
            info.mnemonic = QString::fromLatin1(ins[j].mnemonic);
            info.opStr = QString::fromLatin1(ins[j].op_str);
            chunkIns.append(info);

            if (r.disasmLines.size() < displayedLimit) {
                int displayIndex = static_cast<int>(r.disasmLines.size());
                r.disasmLines.append(QString::asprintf(
                    "0x%" PRIx64 ":\t%s\t\t%s",
                    ins[j].address, ins[j].mnemonic, ins[j].op_str));
                r.addressToLine.insert(addr, displayIndex);
            } else {
                r.disasmTruncated = true;
            }
        }
        cs_free(ins, count);
        ins = nullptr;

        QVector<InstructionInfo> full = carried;
        full.append(chunkIns);

        const int startFrom = static_cast<int>(carried.size());
        const int fullSize = static_cast<int>(full.size());

        for (int i = startFrom; i < fullSize; ++i) {
            if (full[i].mnemonic.compare("ret", Qt::CaseInsensitive) != 0) continue;
            for (int start = i - 1; start >= 0 && (i - start) <= MAX_GADGET_LEN; --start) {
                if (full[start].mnemonic.compare("ret", Qt::CaseInsensitive) == 0) break;
                if (!isSimpleGadgetInsn(full[start].mnemonic)) break;

                QString type, reg;
                if (!classifyGadget(full, start, i, type, reg)) continue;

                QStringList parts;
                for (int k = start; k <= i; ++k) {
                    parts.append(QString::asprintf(
                        "0x%" PRIx64 ": %s %s",
                        full[k].address,
                        full[k].mnemonic.toUtf8().constData(),
                        full[k].opStr.toUtf8().constData()));
                }
                quint64 va = full[start].address;
                quint64 rva = va - imageBase;
                QString display = QString::asprintf("0x%llx  rva=0x%llx  ",
                                                    static_cast<unsigned long long>(va),
                                                    static_cast<unsigned long long>(rva))
                                  + parts.join(" ; ") + " [" + type + "]";

                if (seenGadgets.contains(display)) continue;
                seenGadgets.insert(display);

                GadgetInfo g;
                g.address = va;
                g.regName = reg;
                g.display = display;
                g.type = type;
                g.rva = rva;
                r.gadgets.append(g);

                if (r.gadgets.size() >= MAX_GADGETS) { r.gadgetsTruncated = true; break; }
            }
            if (r.gadgetsTruncated) break;
        }

        carried.clear();
        const int chunkSize = static_cast<int>(chunkIns.size());
        int keepFrom = std::max(0, chunkSize - MAX_GADGET_LEN);
        for (int k = keepFrom; k < chunkSize; ++k) carried.append(chunkIns[k]);

        if (r.gadgetsTruncated) break;
    }

    cs_close(&handle);
    file.unmap(const_cast<uchar*>(mapped));

    r.ok = true;
    return r;
}

void DisasmWorker::process()
{
    DisasmResult r = performDisassembly(m_path, 50000);
    emit resultReady(r);
}

void MainWindow::applyDisasmResult(const DisasmResult& result)
{
    ui->pushButton->setEnabled(true);
    statusBar()->clearMessage();

    if (!result.ok) {
        ui->plainTextEdit->appendPlainText(log_beg + "Error: " + result.error);
        return;
    }
    for (const QString& msg : result.logMessages)
        ui->plainTextEdit->appendPlainText(log_beg + msg);

    if (auto* existing = qobject_cast<QStringListModel*>(ui->listView->model())) {
        existing->setStringList(result.disasmLines);
    } else {
        auto* model = new QStringListModel(this);
        model->setStringList(result.disasmLines);
        ui->listView->setModel(model);
    }
    if (result.disasmTruncated)
        ui->plainTextEdit->appendPlainText(log_beg + "Disassembly view truncated to 50000 lines (scan ran over the full .text).");

    addressToLine = result.addressToLine;
    allGadgets = result.gadgets;
    refreshGadgetView();

    if (result.gadgetsTruncated)
        ui->plainTextEdit->appendPlainText(log_beg + "Gadget limit (500000) reached, further hits were discarded.");

    ui->plainTextEdit->appendPlainText(log_beg + "Gadget scan complete: " + QString::number(allGadgets.size()) + " gadgets.");
}

void MainWindow::refreshGadgetView()
{
    QStringList display;
    int limit = std::min(gadgetDisplayLimit, static_cast<int>(allGadgets.size()));
    display.reserve(limit);
    for (int i = 0; i < limit; ++i)
        display.append(allGadgets[i].display);

    if (auto* existing = qobject_cast<QStringListModel*>(ui->listView_3->model())) {
        existing->setStringList(display);
    } else {
        auto* model = new QStringListModel(this);
        model->setStringList(display);
        ui->listView_3->setModel(model);
    }
}

void MainWindow::routeAdding()
{
    //not for route adding, but for Pattern Creation!

    bool ok;
    int payloadLength = QInputDialog::getInt(this, tr("Pattern-Length"), tr("Length:"), 0, 1, 2147483647, 1, &ok);
    if (!ok) return;

    QString fullPattern = generateDeBruijn(62, 3);
    currentPatternLength = payloadLength;
    if (fullPattern.length() >= payloadLength)
        currentPattern = fullPattern.left(payloadLength);
    else
        currentPattern = fullPattern;

    ui->plainTextEdit->appendPlainText(log_beg + "\n\nCYCLIC PATTERN OF LENGTH " + QString::number(payloadLength) + ":\n" + currentPattern + "\n[END]\n");
}

void MainWindow::findOffset()
{
    if (currentPattern.isEmpty()) {
        ui->plainTextEdit->appendPlainText(log_beg + "ERROR: Please generate a cyclic pattern first!");
        return;
    }

    bool ok;
    QStringList registers = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"
    };
    QString reg = QInputDialog::getItem(this, "Find Offset", "Select overwritten register:", registers, 0, false, &ok);
    if (!ok || reg.isEmpty()) return;

    int byteLength = reg.startsWith("r") ? 8 : 4;

    QString hexStr = QInputDialog::getText(this, "Find Offset", "Enter overwritten value (hex, e.g. 0x41424344):", QLineEdit::Normal, "0x", &ok);
    if (!ok || hexStr.isEmpty()) return;
    if (hexStr.startsWith("0x", Qt::CaseInsensitive)) hexStr = hexStr.mid(2);

    bool parseOk;
    unsigned long long val = hexStr.toULongLong(&parseOk, 16);
    if (!parseOk) {
        ui->plainTextEdit->appendPlainText(log_beg + "ERROR: Invalid hex value!");
        return;
    }

    QByteArray searchBytes;
    if (byteLength == 4) {
        uint32_t v = static_cast<uint32_t>(val);
        for (int i = 0; i < 4; ++i) searchBytes.append(static_cast<char>((v >> (i * 8)) & 0xFF));
    } else {
        for (int i = 0; i < 8; ++i) searchBytes.append(static_cast<char>((val >> (i * 8)) & 0xFF));
    }

    qsizetype idx = currentPattern.toLatin1().indexOf(searchBytes);
    if (idx != -1) {
        currentOffset = static_cast<int>(idx);
        ui->plainTextEdit->appendPlainText(log_beg + "Offset found: " + QString::number(currentOffset) + " (register: " + reg + ")");
        QString txt = ui->plainTextEdit_2->toPlainText();
        QRegularExpression re("offset\\s*=\\s*\\d+");
        if (txt.contains(re))
            txt.replace(re, "offset=" + QString::number(currentOffset));
        else
            txt += "\noffset=" + QString::number(currentOffset);
        ui->plainTextEdit_2->setPlainText(txt);
    } else {
        ui->plainTextEdit->appendPlainText(log_beg + "ERROR: Value " + hexStr + " was not found in the pattern! (Wrong value or wrong byte length?)");
    }
}

void MainWindow::limitChains()
{
    bool ok;
    int limit = QInputDialog::getInt(this, "Limit Chains", "Max gadgets to display:", gadgetDisplayLimit, 1, 1000000, 1, &ok);
    if (!ok) return;
    gadgetDisplayLimit = limit;
    refreshGadgetView();
    ui->plainTextEdit->appendPlainText(log_beg + "Gadget display limited to " + QString::number(limit) + ".");
}

void MainWindow::resetLimit()
{
    gadgetDisplayLimit = 100000;
    refreshGadgetView();
    ui->plainTextEdit->appendPlainText(log_beg + "Gadget limit reset (100000).");
}

void MainWindow::tryExploit()
{
    QString script = ui->plainTextEdit_2->toPlainText();
    if (script.trimmed().isEmpty()) {
        ui->plainTextEdit->appendPlainText(log_beg + "Exploit window is empty.");
        return;
    }
    bool ok;
    QString pythonPath = QInputDialog::getText(this, "Try Exploit", "Python executable:", QLineEdit::Normal, "python", &ok);
    if (!ok || pythonPath.isEmpty()) return;

    QString tempPath = QDir::tempPath() + "/chainstrike_exploit_" +
                       QString::number(QDateTime::currentMSecsSinceEpoch()) + ".py";
    QFile f(tempPath);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        ui->plainTextEdit->appendPlainText(log_beg + "Could not write temp script.");
        return;
    }
    f.write(script.toUtf8());
    f.close();

    QProcess proc;
    proc.setProcessChannelMode(QProcess::MergedChannels);
    proc.start(pythonPath, {tempPath});
    if (!proc.waitForStarted(3000)) {
        ui->plainTextEdit->appendPlainText(log_beg + "Failed to start: " + proc.errorString());
        QFile::remove(tempPath);
        return;
    }
    ui->plainTextEdit->appendPlainText(log_beg + "Running exploit script (timeout 30s)...");
    if (!proc.waitForFinished(30000)) {
        proc.kill();
        proc.waitForFinished(2000);
        ui->plainTextEdit->appendPlainText(log_beg + "Timeout - script terminated.");
    }
    QByteArray out = proc.readAll();
    if (!out.isEmpty()) ui->plainTextEdit->appendPlainText(QString::fromLocal8Bit(out));
    ui->plainTextEdit->appendPlainText(log_beg + "Script finished (exit " + QString::number(proc.exitCode()) + ").");
    QFile::remove(tempPath);
}

void MainWindow::showDelete(const QPoint &pos)
{
    QModelIndex index = ui->listView_2->indexAt(pos);
    if (!index.isValid()) return;
    int row = index.row();

    QMenu menu;
    QAction* del = menu.addAction("Delete Route");
    QAction* up = menu.addAction("Move Up");
    QAction* down = menu.addAction("Move Down");
    QAction* chosen = menu.exec(ui->listView_2->viewport()->mapToGlobal(pos));
    if (!chosen) return;

    if (chosen == del) {
        routesCreated.removeAt(row);
        ui->plainTextEdit->appendPlainText(log_beg + "Route deleted.");
    } else if (chosen == up && row > 0) {
        routesCreated.swapItemsAt(row, row - 1);
    } else if (chosen == down && row < static_cast<int>(routesCreated.size()) - 1) {
        routesCreated.swapItemsAt(row, row + 1);
    } else {
        return;
    }
    routeModel->setStringList(routesCreated);
}

void MainWindow::showRouteMenu(const QPoint &pos)
{
    QModelIndex index = ui->listView_3->indexAt(pos);
    if (!index.isValid()) return;

    QMenu menu;
    QAction *action = menu.addAction("Add to Route");
    QAction *jump = menu.addAction("Jump in Disassembly");
    QAction *chosen = menu.exec(ui->listView_3->viewport()->mapToGlobal(pos));
    if (!chosen) return;

    QString text = index.data().toString();

    QRegularExpression addrRegex("0x([0-9A-Fa-f]+)");
    QRegularExpression rvaRegex("rva=0x([0-9A-Fa-f]+)");
    QRegularExpressionMatch addrMatch = addrRegex.match(text);
    QRegularExpressionMatch rvaMatch = rvaRegex.match(text);

    if (chosen == jump) {
        if (!addrMatch.hasMatch()) return;
        quint64 addr = addrMatch.captured(1).toULongLong(nullptr, 16);
        if (addressToLine.contains(addr)) {
            int line = addressToLine.value(addr);
            QModelIndex target = ui->listView->model()->index(line, 0);
            ui->listView->setCurrentIndex(target);
            ui->listView->scrollTo(target);
        } else {
            ui->plainTextEdit->appendPlainText(log_beg + "Address not in displayed disassembly (possibly truncated).");
        }
        return;
    }

    if (chosen != action) return;

    if (!addrMatch.hasMatch() || !rvaMatch.hasMatch()) {
        ui->plainTextEdit->appendPlainText(log_beg + "Could not parse address/RVA from entry.");
        return;
    }
    quint64 va = addrMatch.captured(1).toULongLong(nullptr, 16);
    quint64 rva = rvaMatch.captured(1).toULongLong(nullptr, 16);

    bool ok;
    QString routeName = QInputDialog::getText(this, "Add Route", "Route name", QLineEdit::Normal, "", &ok);
    if (!ok) return;
    QString value = QInputDialog::getText(this, "Add Route", "Register value (hex, e.g. 0xdeadbeef)", QLineEdit::Normal, "0x", &ok);
    if (!ok || value.isEmpty()) return;

    QStringList registers = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    QString reg;
    for (const QString &r : registers) {
        if (text.contains(r, Qt::CaseInsensitive)) { reg = r; break; }
    }
    if (reg.isEmpty()) {
        ui->plainTextEdit->appendPlainText(log_beg + "No register recognized in gadget.");
        return;
    }

    QString rvaHex = "0x" + QString::number(rva, 16);
    QString vaHex  = "0x" + QString::number(va, 16);
    ui->plainTextEdit_2->appendPlainText("magicalPackage += p64(module_base + " + rvaHex + ")  # static VA: " + vaHex);
    ui->plainTextEdit_2->appendPlainText("payload += p64(" + value + ")");

    QString routeEntry = routeName + ": " + reg + " = " + value + " @ rva=" + rvaHex;
    routesCreated.append(routeEntry);
    routeModel->setStringList(routesCreated);
    ui->plainTextEdit->appendPlainText(log_beg + "Route added (ASLR-safe): " + routeEntry + " (static VA: " + vaHex + ")");
}

void MainWindow::binaryLoading()
{
    QString fileName = QFileDialog::getOpenFileName(nullptr, "Select Binary to analyze", QDir::currentPath(), "All Files(*);; Executable Files (*.exe)");
    if (fileName.isEmpty()) {
        ui->plainTextEdit->appendPlainText(log_beg + "Something went wrong while trying to load the file..");
        return;
    }
    QFileInfo fi(fileName);
    if (fi.size() > maxFileSize) {
        ui->plainTextEdit->appendPlainText(log_beg + "File too large (" + QString::number(fi.size()) + " bytes). Maximum: 500 MB.");
        return;
    }

    ui->plainTextEdit->appendPlainText(log_beg + "File provided for analysis -> ['" + fileName + "']..");

    QString txt = ui->plainTextEdit_2->toPlainText();
    QString forwardPath = QString(fileName).replace("\\", "/");
    QRegularExpression re("exe_path\\s*=\\s*r?\"[^\"]*\"");
    QString newLine = "exe_path = \"" + forwardPath + "\"";
    if (txt.contains(re))
        txt.replace(re, newLine);
    else
        txt.replace("PathHere", forwardPath);
    ui->plainTextEdit_2->setPlainText(txt);

    ui->pushButton->setEnabled(false);
    statusBar()->showMessage("Disassembling .text section...");
    ui->plainTextEdit->appendPlainText(log_beg + "Disassembling ... UI stays responsive.");

    QThread* thread = new QThread;
    DisasmWorker* worker = new DisasmWorker(fileName);
    worker->moveToThread(thread);
    connect(thread, &QThread::started, worker, &DisasmWorker::process);
    connect(worker, &DisasmWorker::resultReady, this, &MainWindow::applyDisasmResult);
    connect(worker, &DisasmWorker::resultReady, thread, &QThread::quit);
    connect(worker, &DisasmWorker::resultReady, worker, &QObject::deleteLater);
    connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    qRegisterMetaType<DisasmResult>("DisasmResult");
    setWindowIcon(QIcon(":/logo.ico"));
    //morgen oder wann auch immer hier..
    //1. -> Nach dem man eine Route durch Rechts-Klick hinzugefügt hat, soll im Exploit-Window es in dem format: magicalPackage+=p64(GadgetAddressHere) hinzugefügt werden. außerdem payload += p64(ValueHere) (WICHTIG FÜRS ANFANGEN AN MEIN SPÄTERES ICH: Nutze die Infos aus der selecten listView_3!)
    //2. -> in "Chains found" rechts klick implementieren Namens "Jump in Disassembly.." der im Disassembly window zu genau der stelle springt
    //3. -> limit founded chains-button implementieren
    //4. -> außerdem den reset-button zum funktionieren bringen..
    //5. -> ..und machen das man in listView_2 (Route-Liste) dinge verschieben kann nach oben oder unten bzw löschen kann
    //6. -> Problem falls Claude das liest: Ab bspw 200mb reagiert die UI nicht mehr, außerdem die frage ob aktueller Ansatz so gut ist, oder ob Live Payload writing sinnvoller ist.Sprich, während das Binary am Laufen ist.

    ui->widget->setStyleSheet("background: black; border-radius: 10px;");
    ui->widget->setMinimumWidth(171);
    ui->widget->setMaximumWidth(171);
    ui->widget->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);

    ui->pushButton->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    ui->pushButton_2->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    ui->pushButton_3->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);

    QVBoxLayout *sidebarLayout = new QVBoxLayout(ui->widget);
    sidebarLayout->setContentsMargins(12, 12, 12, 12);
    sidebarLayout->setSpacing(8);
    sidebarLayout->addWidget(ui->pushButton);
    sidebarLayout->addWidget(ui->pushButton_2);
    sidebarLayout->addWidget(ui->pushButton_3);
    sidebarLayout->addWidget(ui->pushButton_4);
    sidebarLayout->addWidget(ui->pushButton_5);
    sidebarLayout->addWidget(ui->label_6);
    sidebarLayout->addWidget(ui->pushButton_6);
    sidebarLayout->addStretch(1);

    ui->plainTextEdit_2->setPlainText(
        "import struct, subprocess, time, os\n"
        "\n"
        "def p64(x):\n"
        "    return struct.pack('<Q', x)\n"
        "\n"
        "exe_path = \"PathHere\"\n"
        "p = subprocess.Popen([exe_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
        "\n"
        "module_base = 0\n"
        "try:\n"
        "    import pymem, pymem.process\n"
        "    time.sleep(0.5)\n"
        "    exe_name = os.path.basename(exe_path)\n"
        "    pm = pymem.Pymem(exe_name)\n"
        "    mod = pymem.process.module_from_name(pm.process_handle, exe_name)\n"
        "    module_base = mod.lpBaseOfDll\n"
        "    print(f'[+] {exe_name} base = {hex(module_base)}')\n"
        "except Exception as e:\n"
        "    print(f'[!] Could not auto-resolve base ({e}). Set module_base manually.')\n"
        "\n"
        "offset = 0\n"
        "magicalPackage = b'A' * offset\n"
        "payload = b''\n"
        );

    const QString listStyle =
        "QListView {"
        "   background-color: black;"
        "   border-radius: 10px;"
        "   padding: 6px;"
        "   color: white;"
        "}"
        "QListView::item:selected {"
        "   background-color: #252a40;"
        "   color: white;"
        "}"
        "QListView::item:hover {"
        "   background-color: #e0e4f0;"
        "}";
    ui->listView->setStyleSheet(listStyle);
    ui->listView_2->setStyleSheet(listStyle);
    ui->listView_3->setStyleSheet(listStyle);
    ui->plainTextEdit_2->setStyleSheet("color: red; background: black");

    connect(ui->listView_3, &QListView::customContextMenuRequested, this, &MainWindow::showRouteMenu);
    connect(ui->listView_2, &QListView::customContextMenuRequested, this, &MainWindow::showDelete);

    routeModel = new QStringListModel(this);
    ui->listView_2->setModel(routeModel);
    ui->listView_3->setContextMenuPolicy(Qt::CustomContextMenu);

    for (QListView* lv : {ui->listView, ui->listView_2, ui->listView_3}) {
        lv->setFrameShape(QFrame::NoFrame);
        lv->setAttribute(Qt::WA_StyledBackground, true);
        lv->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    }

    QWidget *rightContainer = new QWidget(ui->centralwidget);
    QVBoxLayout *rightMainLayout = new QVBoxLayout(rightContainer);
    rightMainLayout->setContentsMargins(8, 8, 8, 8);
    rightMainLayout->setSpacing(8);

    QHBoxLayout *topRow = new QHBoxLayout();
    QVBoxLayout *routesLayout = new QVBoxLayout();
    routesLayout->addWidget(ui->label_2);
    routesLayout->addWidget(ui->listView_2);
    QVBoxLayout *disasmLayout = new QVBoxLayout();
    disasmLayout->addWidget(ui->label);
    disasmLayout->addWidget(ui->listView);
    QVBoxLayout *logsLayout = new QVBoxLayout();
    logsLayout->addWidget(ui->label_3);
    logsLayout->addWidget(ui->plainTextEdit);
    topRow->addLayout(routesLayout, 1);
    topRow->addLayout(disasmLayout, 3);
    topRow->addLayout(logsLayout, 1);

    QHBoxLayout *bottomRow = new QHBoxLayout();
    QVBoxLayout *exploitLayout = new QVBoxLayout();
    exploitLayout->addWidget(ui->label_5);
    exploitLayout->addWidget(ui->plainTextEdit_2);
    QVBoxLayout *chainsLayout = new QVBoxLayout();
    chainsLayout->addWidget(ui->label_4);
    chainsLayout->addWidget(ui->listView_3);
    bottomRow->addLayout(exploitLayout, 1);
    bottomRow->addLayout(chainsLayout, 1);

    rightMainLayout->addLayout(topRow, 1);
    rightMainLayout->addLayout(bottomRow, 1);

    QHBoxLayout *mainLayout = new QHBoxLayout(ui->centralwidget);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);
    mainLayout->addWidget(ui->widget);
    mainLayout->addWidget(rightContainer, 1);

    connect(ui->pushButton_2, &QPushButton::clicked, this, &MainWindow::routeAdding);
    connect(ui->pushButton,   &QPushButton::clicked, this, &MainWindow::binaryLoading);
    connect(ui->pushButton_4, &QPushButton::clicked, this, &MainWindow::findOffset);
    connect(ui->pushButton_3, &QPushButton::clicked, this, &MainWindow::tryExploit);
    connect(ui->pushButton_5, &QPushButton::clicked, this, &MainWindow::limitChains);
    connect(ui->pushButton_6, &QPushButton::clicked, this, &MainWindow::resetLimit);
}

MainWindow::~MainWindow()
{
    delete ui;
}