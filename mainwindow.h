#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QModelIndexList>
#include <QMainWindow>
#include <QFileDialog>
#include <QStringListModel>
#include <QVector>
#include <QHash>
#include <QObject>

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

struct GadgetInfo {
    quint64 address;
    QString regName;
    QString display;
    QString type;
    quint64 rva;
};

struct DisasmResult {
    bool ok = false;
    QString error;
    QStringList disasmLines;
    bool disasmTruncated = false;
    QVector<GadgetInfo> gadgets;
    bool gadgetsTruncated = false;
    QStringList logMessages;
    QHash<quint64, int> addressToLine;
};

Q_DECLARE_METATYPE(DisasmResult)

class DisasmWorker : public QObject
{
    Q_OBJECT
public:
    explicit DisasmWorker(const QString& path, QObject* parent = nullptr)
        : QObject(parent), m_path(path) {}
public slots:
    void process();
signals:
    void resultReady(const DisasmResult& result);
private:
    QString m_path;
};

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void routeAdding();
    void binaryLoading();
    void findOffset();
    void tryExploit();
    void limitChains();
    void resetLimit();

private:
    Ui::MainWindow *ui;
    QDialog* routeAddingDialog;
    void showRouteMenu(const QPoint &pos);
    void showDelete(const QPoint &pos);
    void applyDisasmResult(const DisasmResult& result);
    void refreshGadgetView();
    QStringList routesCreated;
    QStringListModel *routeModel;
    int currentPatternLength = 0;
    QString currentPattern = "";
    int currentOffset = -1;
    QVector<GadgetInfo> allGadgets;
    int gadgetDisplayLimit = 100000;
    const int displayedDisasmCount = 50000;
    const qint64 maxFileSize = 500LL * 1024 * 1024;
    QHash<quint64, int> addressToLine;
};

#endif