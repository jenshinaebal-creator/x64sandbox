#include "gui/hexview.h"

#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

HexView::HexView(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    auto* bar = new QHBoxLayout;
    bar->addWidget(new QLabel("Address (hex):", this));
    address_ = new QLineEdit("140000000", this);
    address_->setMaximumWidth(180);
    bar->addWidget(address_);
    bar->addWidget(new QLabel("Length:", this));
    length_ = new QSpinBox(this);
    length_->setRange(16, 65536);
    length_->setValue(512);
    length_->setSingleStep(256);
    bar->addWidget(length_);
    auto* go = new QPushButton("Read", this);
    connect(go, &QPushButton::clicked, this, [this] {
        bool ok = false;
        quint64 addr = address_->text().toULongLong(&ok, 16);
        if (!ok) return;
        emit readRequested(addr, length_->value());
    });
    bar->addWidget(go);
    bar->addStretch();
    status_ = new QLabel("", this);
    status_->setObjectName("monoLabel");
    bar->addWidget(status_);
    layout->addLayout(bar);

    view_ = new QPlainTextEdit(this);
    view_->setReadOnly(true);
    view_->setObjectName("monoView");
    view_->setLineWrapMode(QPlainTextEdit::NoWrap);
    layout->addWidget(view_);
}

void HexView::setData(quint64 addr, const QByteArray& data)
{
    QString text;
    text.reserve(data.size() * 5);
    for (int i = 0; i < data.size(); i += 16) {
        QString line = QString("%1  ").arg(addr + (quint64)i, 16, 16, QChar('0')).toUpper();
        QString ascii;
        for (int j = 0; j < 16; j++) {
            if (i + j < data.size()) {
                unsigned char c = (unsigned char)data[i + j];
                line += QString("%1 ").arg(c, 2, 16, QChar('0')).toUpper();
                ascii += (c >= 0x20 && c < 0x7F) ? QChar(c) : '.';
            } else {
                line += "   ";
                ascii += ' ';
            }
            if (j == 7) line += ' ';
        }
        text += line + " |" + ascii + "|\n";
    }
    view_->setPlainText(text);
    status_->setText(QString("%1 bytes").arg(data.size()));
}

void HexView::setDefaultAddress(quint64 addr)
{
    address_->setText(QString::number(addr, 16));
}

quint64 HexView::address() const
{
    return address_->text().toULongLong(nullptr, 16);
}
