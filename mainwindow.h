#ifndef MAINWINDOW_H
#define MAINWINDOW_H
#include <QModelIndexList>
#include <QMainWindow>
#include <QFileDialog>
#include <QStringListModel>
QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void routeAdding();
    void binaryLoading();

private:
    Ui::MainWindow *ui;
    QDialog* routeAddingDialog;
    void showRouteMenu(const QPoint &pos);
    void showDelete(const QPoint &pos);
    QStringList routesCreated;
    QStringListModel *routeModel;
};
#endif // MAINWINDOW_H