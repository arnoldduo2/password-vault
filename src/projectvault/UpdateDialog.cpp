/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "UpdateDialog.h"

#include "UpdateService.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QVBoxLayout>

namespace ProjectVault
{
UpdateDialog::UpdateDialog(UpdateService& updates, QWidget* parent)
    : QDialog(parent)
    , m_updates(updates)
{
    setObjectName(QStringLiteral("updateDialog"));
    setWindowTitle(tr("Update Vaultwerk"));
    auto* layout = new QVBoxLayout(this);
    const auto addLabel = [layout](const QString& text) {
        auto* label = new QLabel(text);
        // Versions and errors come from outside: never rich text.
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        layout->addWidget(label);
        return label;
    };
    const auto& release = updates.available();
    addLabel(tr("Vaultwerk %1 is available. You have %2.")
                 .arg(release ? release->manifest.version : QString(), updates.currentVersion()));
    auto* notes = new QPlainTextEdit();
    notes->setObjectName(QStringLiteral("updateNotes"));
    notes->setAccessibleName(tr("Release notes"));
    notes->setReadOnly(true);
    notes->setPlainText(release ? release->manifest.notes : QString());
    notes->setMinimumHeight(180);
    layout->addWidget(notes);
    addLabel(tr("After the download, Vaultwerk locks and closes and the setup starts. Your vault is not changed."));
    m_status = addLabel({});
    m_status->setObjectName(QStringLiteral("updateStatus"));
    m_progress = new QProgressBar();
    m_progress->setRange(0, 0);
    m_progress->setTextVisible(false);
    m_progress->hide();
    layout->addWidget(m_progress);
    auto* buttons = new QHBoxLayout();
    buttons->addStretch(1);
    auto* later = new QPushButton(tr("Later"));
    buttons->addWidget(later);
    m_install = new QPushButton(tr("Download and install"));
    m_install->setObjectName(QStringLiteral("primary"));
    m_install->setAccessibleName(tr("Download and install"));
    m_install->setEnabled(release.has_value());
    buttons->addWidget(m_install);
    layout->addLayout(buttons);
    connect(later, &QPushButton::clicked, this, &UpdateDialog::reject);
    connect(m_install, &QPushButton::clicked, this, &UpdateDialog::startDownload);
    connect(&updates, &UpdateService::downloadFinished, this, &UpdateDialog::finishDownload);
}

void UpdateDialog::reject()
{
    if (m_downloading) {
        m_updates.cancel();
        m_downloading = false;
    }
    QDialog::reject();
}

void UpdateDialog::startDownload()
{
    if (m_updates.busy()) {
        m_status->setText(tr("Still checking for updates. Try again in a moment."));
        return;
    }
    m_downloading = true;
    m_install->setEnabled(false);
    m_status->setText(tr("Downloading and checking..."));
    m_progress->show();
    m_updates.download();
}

void UpdateDialog::finishDownload(bool ready)
{
    if (!m_downloading) {
        return;
    }
    m_downloading = false;
    m_progress->hide();
    if (ready) {
        accept();
        emit readyToInstall();
        return;
    }
    m_status->setText(m_updates.lastError());
    m_install->setEnabled(true);
}
} // namespace ProjectVault
