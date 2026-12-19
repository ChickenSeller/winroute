#pragma once

#include "core/TrafficEditor.h"

#include <QWidget>

class QComboBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;

// The messages held at breakpoints: a list on the left, the selected one on
// the right to edit (head and body, the body as text or hex), and buttons to
// send it on as edited or unchanged, or to drop it. A message nobody answers
// passes unchanged after TrafficEditor::kBreakpointTimeoutSec.
class BreakpointWindow : public QWidget {
    Q_OBJECT
public:
    explicit BreakpointWindow(TrafficEditor *editor, QWidget *parent = nullptr);

private:
    void refresh();
    void display(const EditItem &item);
    void settle(EditResult::Kind kind);
    bool edited(EditItem *out, QString *error) const;
    void setBodyFormat(bool hex);
    void tick();

    TrafficEditor *m_editor;
    QTreeWidget *m_list;
    QLabel *m_title;
    QLabel *m_countdown;
    QLabel *m_headLabel;
    QPlainTextEdit *m_head;
    QComboBox *m_format;      // body as text or hex
    QComboBox *m_wsType;      // WebSocket: text or binary
    QPlainTextEdit *m_body;
    QPushButton *m_send;
    QPushButton *m_pass;
    QPushButton *m_drop;
    QPushButton *m_passAll;
    QList<EditItem> m_items;
    quint64 m_shown = 0;      // id of the message in the editor
    EditItem m_current;
    bool m_hex = false;
};
