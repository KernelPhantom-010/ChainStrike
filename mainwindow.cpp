#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <fstream>
#include <QInputDialog>
#include <QString>
#include <QListView>
#include <QStringListModel>
#include <capstone/capstone.h>
#include <QRandomGenerator>

struct chainsList{
    uint64_t addressOfGadget;
    QString registerName;
    QString fullInstruction;
    uint64_t rva;
};

std::vector<chainsList> chainsListAppend;
QString log_beg = "[CNSE_LOG] ";

QString GetRandomString(int length)
{
    const QString possibleCharacters("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");
    const int randomStringLength = length; // assuming you want random strings of 12 characters

    QString randomString;
    for(int i=0; i<randomStringLength; ++i)
    {
        int index = QRandomGenerator::global()->bounded(possibleCharacters.length());
        QChar nextChar = possibleCharacters.at(index);
        randomString.append(nextChar);
    }
    return randomString;
}


void MainWindow::routeAdding()
{
    //not for route adding, but for Pattern Creation!

    bool ok;
    int payloadLength = QInputDialog::getInt(this, tr("Pattern-Length"), tr("Length:"), 0, 1, 2147483647, 1, &ok);
    QString rndmpattern = GetRandomString(payloadLength);
    ui->plainTextEdit->appendPlainText(log_beg + "\n\nCYCLIC PATTERN OF LENGTH " + QString::number(payloadLength) + ":\n" + rndmpattern + "\n[END]\n");
}




void MainWindow::showDelete(const QPoint &pos){
    QModelIndex index = ui->listView_2->indexAt(pos);
    if (!index.isValid()) return;
    QMenu menu;
    QAction* action = menu.addAction("Delete Route");

    if (menu.exec(ui->listView_2->viewport()->mapToGlobal(pos)) != action)
        return;

    int row = index.row();

    routesCreated.removeAt(row);

    routeModel->setStringList(routesCreated);
    ui->plainTextEdit->appendPlainText(log_beg + "Route deleted");

}
void MainWindow::showRouteMenu(const QPoint &pos)
{
    QModelIndex index = ui->listView_3->indexAt(pos);
    if (!index.isValid()) return;

    QMenu menu;
    QAction *action = menu.addAction("Add to Route");

    if (menu.exec(ui->listView_3->viewport()->mapToGlobal(pos)) != action)
        return;

    bool ok;
    QString routeName = QInputDialog::getText(
        this, "Add Route", "Route name", QLineEdit::Normal, "", &ok);

    if (!ok) return;

    QString value = QInputDialog::getText(
        this, "Add Route", "Register value", QLineEdit::Normal, "", &ok);

    if (!ok) return;

    QString text = index.data().toString();

    QRegularExpression regex("0x[0-9A-Fa-f]+");
    QRegularExpressionMatch match = regex.match(text);

    if (match.hasMatch()){
        QString addressCaptured = match.captured();
        ui->plainTextEdit_2->appendPlainText("\nmagicalPackage+=p64(" +addressCaptured + ")");
    }

    QStringList registers = {
        "rax", "rbx", "rcx", "rdx",
        "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11",
        "r12", "r13", "r14", "r15"
    };

    QString reg;

    for (const QString &r : registers) {
        if (text.contains(r, Qt::CaseInsensitive)) {
            reg = r;
            break;
        }
    }

    if (reg.isEmpty()){
        qDebug() << "No Register found:" << text;
        return;
    }


    QString routeEntry = routeName + ": " + reg + " = " + value;

    routesCreated.append(routeEntry);

    routeModel->setStringList(routesCreated);

    qDebug() << "Routes:" << routesCreated;
    qDebug() << "Model rows:" << routeModel->rowCount();
    ui->plainTextEdit->appendPlainText(
        log_beg + "Route added: " + routeName + " " + reg + " -> " + value);
}





void MainWindow::binaryLoading(){
    QString fileName = QFileDialog::getOpenFileName(nullptr, "Select Binary to analyze", QDir::currentPath(), "All Files(*);; Executable Files (*.exe)");
    if (!fileName.isEmpty()){
        ui->plainTextEdit->appendPlainText(log_beg + "File provided for analysis -> ['" + fileName + "']..");
        QString wizardWords = ui->plainTextEdit_2->toPlainText();
        wizardWords.replace("PathHere", fileName);
        ui->plainTextEdit_2->setPlainText(wizardWords);
    }else{
        ui->plainTextEdit->appendPlainText(log_beg + "Something went wrong while trying to load the file..");
        return;
    }

    csh disasHandle;
    cs_insn * ins;
    size_t count = 0;

    std::ifstream fileStreamm(fileName.toStdString().c_str(), std::ios::in | std::ios::binary);
    if (!fileStreamm){ui->plainTextEdit->appendPlainText(log_beg + "Couldn't open the file properly."); return;}
    fileStreamm.seekg(0, std::ios::end);
    std::streamsize size = fileStreamm.tellg();
    fileStreamm.seekg(0, std::ios::beg);
    std::vector<char> fileContent(size);
    if (fileStreamm.read(fileContent.data(), size)){
        ui->plainTextEdit->appendPlainText(log_beg + "Successfully wrote the file content into memory.");
    }
    fileStreamm.close();
    if (fileContent.size() < sizeof(IMAGE_DOS_HEADER)) {
        ui->plainTextEdit->appendPlainText("Invalid file: too small.");
        return;
    }
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &disasHandle) != CS_ERR_OK){
        ui->plainTextEdit->appendPlainText(log_beg + "Couldn't open the file in Capstone..");
        return;
    }

    auto dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(fileContent.data());
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        ui->plainTextEdit->appendPlainText("Invalid DOS signature.");
        return;
    }if (dosHeader->e_lfanew < 0 ||
        static_cast<size_t>(dosHeader->e_lfanew) >
            fileContent.size() - sizeof(IMAGE_NT_HEADERS64)) {
        ui->plainTextEdit->appendPlainText("Invalid PE header offset.");
        return;
    }

    auto ntHeader = reinterpret_cast<PIMAGE_NT_HEADERS64>(fileContent.data() + dosHeader->e_lfanew);
    if (ntHeader->Signature != IMAGE_NT_SIGNATURE) {
        ui->plainTextEdit->appendPlainText("Invalid PE signature.");
        return;
    }
    auto section = IMAGE_FIRST_SECTION(ntHeader);
    QStringListModel* model = new QStringListModel(this);
    model->setStringList(QStringList());
    ui->listView->setModel(model);
    auto *model_chains = new QStringListModel(this);
    ui->listView_3->setModel(model_chains);
    model_chains->setStringList(QStringList());
    bool raxEntered = false;
    bool validd = true;

    if (validd){
        chainsListAppend.clear();
        for (int i = 0; i < ntHeader->FileHeader.NumberOfSections; ++i, section++){
            if (strcmp(reinterpret_cast<const char*>(section->Name), ".text") == 0){
                const uint8_t* code = reinterpret_cast<const uint8_t*>(fileContent.data() + section->PointerToRawData);
                size_t codeSize = section->SizeOfRawData;
                size_t count = cs_disasm(disasHandle, code, codeSize, ntHeader->OptionalHeader.ImageBase + section->VirtualAddress, 0, &ins);
                if (count > 0){
                    ui->plainTextEdit->appendPlainText(log_beg + "Successfully read bytes! Printing in hex..");
                }else{
                    ui->plainTextEdit->appendPlainText(log_beg + "Error -> failed to disassemble given code!");
                    cs_close(&disasHandle);
                    return;
                }
                QStringList items;

                for (size_t j = 0; j < count; j++)
                {
                    items.append(QString::asprintf(
                        "0x%" PRIx64 ":\t%s\t\t%s",
                        ins[j].address, ins[j].mnemonic, ins[j].op_str));

                    bool currentIsRet = QString::compare(ins[j].mnemonic, "ret", Qt::CaseInsensitive) == 0;

                    if (currentIsRet && j > 0 && QString::compare(ins[j - 1].mnemonic, "pop", Qt::CaseInsensitive) == 0)
                    {
                        chainsList entry;
                        entry.addressOfGadget = ins[j - 1].address;
                        entry.registerName = QString(ins[j - 1].op_str).trimmed();
                        entry.fullInstruction = QString::asprintf(
                            "0x%" PRIx64 ":\t%s %s ; %s",
                            ins[j - 1].address, ins[j - 1].mnemonic, ins[j - 1].op_str, ins[j].mnemonic);
                        chainsListAppend.push_back(entry);
                        entry.rva = ins[j - 1].address
                                    - ntHeader->OptionalHeader.ImageBase;
                    }
                }
                model->setStringList(items);

                QStringList allGadgetsDisplay;
                for (const auto& g : chainsListAppend)
                    allGadgetsDisplay.append(g.fullInstruction);
                model_chains->setStringList(allGadgetsDisplay);
            }
        }
    }else{
        ui->plainTextEdit->appendPlainText(log_beg + "Aborting. Only 64-Bit registers allowed!");
        cs_close(&disasHandle);
        return;
    }

    cs_free(ins, count);
    cs_close(&disasHandle);
}





MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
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
    sidebarLayout->addStretch(1);

    ui->plainTextEdit_2->setPlainText("import struct\nimport subprocess\n\ndef p64(x):\n    return struct.pack('<Q', x)\n\n p = subprocess.Popen(['PathHere'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n\noffset=0\n\nmagicalPackage=b'A'*offset\n");
    ui->listView->setStyleSheet(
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
        "}"
        );
    ui->listView_3->setStyleSheet(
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
        "}"
        );
    ui->listView_2->setStyleSheet(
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
        "}"
        );
    ui->plainTextEdit_2->setStyleSheet("color: red; background: black");
    connect(ui->listView_3, &QListView::customContextMenuRequested,
            this, &MainWindow::showRouteMenu);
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
    connect(ui->pushButton, &QPushButton::clicked, this, &MainWindow::binaryLoading);

}




MainWindow::~MainWindow()
{
    delete ui;
}