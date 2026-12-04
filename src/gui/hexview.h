#pragma once

#include <QByteArray>
#include <QWidget>

class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;

class HexView : public QWidget {
    Q_OBJECT
public:
    explicit HexView(QWidget* parent = nullptr);
    void setData(quint64 addr, const QByteArray& data);
    void setDefaultAddress(quint64 addr);
    quint64 address() const;

signals:
    void readRequested(quint64 addr, int len);

private:
    QLineEdit* address_ = nullptr;
    QSpinBox* length_ = nullptr;
    QPlainTextEdit* view_ = nullptr;
    QLabel* status_ = nullptr;
};
