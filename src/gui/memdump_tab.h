#pragma once

#include <QWidget>

class HexView;
class QLabel;
class QPushButton;

class MemDumpTab : public QWidget {
    Q_OBJECT
public:
    explicit MemDumpTab(QWidget* parent = nullptr);
    void setDefaultAddress(quint64 addr);
    void setMemoryRead(quint64 addr, const QByteArray& data);
    void setDumpResult(const QString& path, bool ok, const QString& error);
    void setStatus(const QString& text);

signals:
    void dumpRequested(const QString& path);
    void readRequested(quint64 addr, int len);

private:
    HexView* hex_ = nullptr;
    QLabel* status_ = nullptr;
};
