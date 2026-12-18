/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "InspectorPane.h"

#include <QApplication>
#include <QDate>
#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStyle>
#include <QTabWidget>
#include <QVariantAnimation>
#include <QVBoxLayout>

namespace ProjectVault
{
namespace
{
bool animationsEnabled()
{
    return QApplication::platformName() != QStringLiteral("offscreen");
}

QLabel* label(const QString& text, const QString& role = {})
{
    auto* widget = new QLabel(text);
    widget->setTextFormat(Qt::PlainText);
    widget->setObjectName(role);
    widget->setWordWrap(true);
    return widget;
}

// Releases the label's reference to a sensitive string, then overwrites that buffer in place:
// once the label has dropped it, the local copy is the only owner, so fill() does not detach.
void wipeText(QLabel* widget, const QString& replacement = {})
{
    auto shown = widget->text();
    widget->setText(replacement);
    shown.fill(QChar());
}

void repolish(QWidget* widget)
{
    widget->style()->unpolish(widget);
    widget->style()->polish(widget);
}

QString findingText(const Finding& finding)
{
    switch (finding.kind) {
    case FindingKind::RotationOverdue:
        return QObject::tr("Rotation overdue by %n day(s)", nullptr, finding.days);
    case FindingKind::RotationSoon:
        return QObject::tr("Rotation due in %n day(s)", nullptr, finding.days);
    case FindingKind::Reused:
        return QObject::tr("Same password as another record");
    case FindingKind::NoTwoFactor:
        return QObject::tr("No two-factor seed linked");
    }
    return {};
}
} // namespace

InspectorPane::InspectorPane(QWidget* parent)
    : QWidget(parent)
{
    setObjectName(QStringLiteral("inspector"));
    setAttribute(Qt::WA_StyledBackground, true);
    setMinimumWidth(340);
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(32, 32, 32, 32);
    outer->setSpacing(0);
    m_stack = new QStackedWidget();
    m_stack->setObjectName(QStringLiteral("inspectorStack"));
    outer->addWidget(m_stack);

    auto* empty = label(tr("Select an item"), QStringLiteral("emptyState"));
    empty->setAlignment(Qt::AlignCenter);
    m_empty = empty;
    m_stack->addWidget(m_empty);

    m_content = new QWidget();
    m_content->setObjectName(QStringLiteral("inspectorContent"));
    auto* layout = new QVBoxLayout(m_content);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(10);
    m_recordTitle = label({}, QStringLiteral("recordTitle"));
    m_recordSubtitle = label({}, QStringLiteral("muted"));
    layout->addWidget(m_recordTitle);
    layout->addWidget(m_recordSubtitle);
    auto* badgeRow = new QHBoxLayout();
    badgeRow->setContentsMargins(0, 0, 0, 2);
    badgeRow->setSpacing(6);
    m_envBadge = label({}, QStringLiteral("badge"));
    m_envBadge->setWordWrap(false);
    m_envBadge->hide();
    m_protectionBadge = label({}, QStringLiteral("badgeAccent"));
    m_protectionBadge->setWordWrap(false);
    m_protectionBadge->hide();
    badgeRow->addWidget(m_envBadge);
    badgeRow->addWidget(m_protectionBadge);
    badgeRow->addStretch(1);
    layout->addLayout(badgeRow);
    m_tabs = new QTabWidget();
    auto* credentials = new QWidget();
    auto* fields = new QVBoxLayout(credentials);
    fields->setContentsMargins(12, 12, 12, 12);
    fields->setSpacing(10);
    m_metadata = label({});
    fields->addWidget(m_metadata);
    m_secret = label(QString(8, QChar(0x2022)), QStringLiteral("secret"));
    m_secret->setAccessibleName(tr("Credential value"));
    auto* scroll = new QScrollArea();
    scroll->setWidgetResizable(true);
    scroll->setWidget(m_secret);
    scroll->setFixedHeight(74);
    m_secretPanel = scroll;
    m_otpCode = label({}, QStringLiteral("mono"));
    m_otpCode->setAccessibleName(tr("Current one-time code"));
    m_otpCode->hide();
    fields->addWidget(m_otpCode);
    fields->addWidget(scroll);
    m_countdownBar = new QProgressBar();
    m_countdownBar->setObjectName(QStringLiteral("countdownBar"));
    m_countdownBar->setTextVisible(false);
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(0);
    m_countdownBar->hide();
    fields->addWidget(m_countdownBar);
    auto* actions = new QHBoxLayout();
    actions->setSpacing(8);
    m_reveal = new QPushButton(tr("Reveal"));
    m_reveal->setObjectName(QStringLiteral("primary"));
    m_copy = new QPushButton(tr("Copy"));
    m_storePayload = new QPushButton(tr("Store value"));
    m_import = new QPushButton(tr("Import file"));
    m_export = new QPushButton(tr("Export file"));
    actions->addWidget(m_reveal);
    actions->addWidget(m_copy);
    actions->addWidget(m_storePayload);
    actions->addWidget(m_import);
    actions->addWidget(m_export);
    actions->addStretch(1);
    fields->addLayout(actions);
    m_status = label({}, QStringLiteral("muted"));
    fields->addWidget(m_status);
    m_edit = new QPushButton(tr("Edit metadata"));
    m_delete = new QPushButton(tr("Delete credential"));
    m_delete->setObjectName(QStringLiteral("destructive"));
    m_console = new QPushButton(tr("Open provider console"));
    auto* metadataActions = new QHBoxLayout();
    metadataActions->setSpacing(8);
    metadataActions->addWidget(m_edit);
    metadataActions->addWidget(m_console);
    metadataActions->addStretch();
    fields->addLayout(metadataActions);
    fields->addWidget(m_delete, 0, Qt::AlignLeft);
    fields->addStretch();
    m_tabs->addTab(credentials, tr("Credentials"));
    m_rotation = label({});
    m_rotation->setMargin(10);
    m_rotation->setAlignment(Qt::AlignTop);
    m_tabs->addTab(m_rotation, tr("Rotation"));
    m_notes = label({});
    m_notes->setMargin(10);
    m_notes->setAlignment(Qt::AlignTop);
    m_tabs->addTab(m_notes, tr("Notes"));
    layout->addWidget(m_tabs, 1);
    m_stack->addWidget(m_content);
    m_stack->setCurrentWidget(m_empty);

    connect(m_tabs, &QTabWidget::currentChanged, this, &InspectorPane::tabChanged);
    connect(m_reveal, &QPushButton::clicked, this, &InspectorPane::revealRequested);
    connect(m_copy, &QPushButton::clicked, this, &InspectorPane::copyRequested);
    connect(m_storePayload, &QPushButton::clicked, this, &InspectorPane::storeValueRequested);
    connect(m_import, &QPushButton::clicked, this, &InspectorPane::importFileRequested);
    connect(m_export, &QPushButton::clicked, this, &InspectorPane::exportFileRequested);
    connect(m_edit, &QPushButton::clicked, this, &InspectorPane::editRequested);
    connect(m_delete, &QPushButton::clicked, this, &InspectorPane::removeRequested);
    connect(m_console, &QPushButton::clicked, this, &InspectorPane::openConsoleRequested);
}

void InspectorPane::setSampleMode(bool sample)
{
    m_sample = sample;
}

void InspectorPane::showEmpty()
{
    mask();
    m_recordTitle->clear();
    m_recordSubtitle->clear();
    m_envBadge->hide();
    m_protectionBadge->hide();
    m_metadata->clear();
    m_rotation->clear();
    m_notes->clear();
    m_status->clear();
    m_stack->setCurrentWidget(m_empty);
}

void InspectorPane::showRecord(const CatalogRecord& record, const QVector<Finding>& findings)
{
    {
        // The controller has already masked for this selection; do not report a second tab change.
        const QSignalBlocker blocker(m_tabs);
        m_tabs->setCurrentIndex(0);
    }
    m_stack->setCurrentWidget(m_content);
    m_recordTitle->setText(record.name);
    m_recordSubtitle->setText(record.service.isEmpty() ? record.type : tr("%1 / %2").arg(record.service, record.type));
    m_envBadge->setText(record.environment);
    m_envBadge->setObjectName(isProductionEnvironment(record.environment) ? QStringLiteral("badgeWarn")
                                                                           : QStringLiteral("badge"));
    m_envBadge->setVisible(!record.environment.isEmpty());
    const bool independentTier = record.protection == tr("Independent vault");
    const auto protText = m_sample                ? record.protection
                          : record.payloadShared ? tr("Catalog password")
                          : record.hasPayload    ? tr("Own password")
                                                 : tr("Metadata only");
    m_protectionBadge->setText(protText);
    m_protectionBadge->setObjectName(record.hasPayload || m_sample ? QStringLiteral("badgeAccent")
                                                                   : QStringLiteral("badge"));
    m_protectionBadge->setVisible(!protText.isEmpty());
    repolish(m_envBadge);
    repolish(m_protectionBadge);
    const auto protection = m_sample                ? record.protection
                            : record.payloadShared ? tr("Standard: shared vault, opens with the catalog password")
                            : record.hasPayload && independentTier
                                ? tr("Independent vault: own file and password")
                            : record.hasPayload ? tr("Separate file with its own password")
                            : independentTier   ? tr("Metadata only (Independent vault tier)")
                                                : tr("Metadata only (Standard tier)");
    QStringList facts;
    if (!record.projects.isEmpty()) {
        facts.append(tr("Project   %1").arg(record.projects.join(QStringLiteral(", "))));
    }
    if (!record.apps.isEmpty()) {
        facts.append(tr("Apps   %1").arg(record.apps.join(QStringLiteral(", "))));
    }
    if (!record.environment.isEmpty()) {
        facts.append(tr("Environment   %1").arg(record.environment));
    }
    facts.append(tr("Protection   %1").arg(protection));
    if (!record.username.isEmpty()) {
        facts.append(tr("Username   %1").arg(record.username));
    }
    if (!record.algorithm.isEmpty()) {
        facts.append(tr("Algorithm   %1").arg(record.algorithm));
    }
    if (!record.variable.isEmpty()) {
        facts.append(tr("Variable   %1").arg(record.variable));
    }
    if (!record.account.isEmpty()) {
        facts.append(tr("Account   %1").arg(record.account));
    }
    m_secretPanel->setVisible(m_sample || (record.hasPayload && !record.payloadFile));
    m_copy->setVisible(m_sample);
#ifdef VAULTWERK_ENABLE_PROTECTED_CLIPBOARD
    m_copy->setVisible(m_sample || (record.hasPayload && !record.payloadFile
                                    && QApplication::platformName() == QStringLiteral("windows")));
#endif
    m_reveal->setVisible(m_sample || (record.hasPayload && !record.payloadFile));
    m_storePayload->setVisible(!m_sample && !record.payloadFile);
    m_storePayload->setText(record.hasPayload ? tr("Replace value") : tr("Store value"));
    m_import->setVisible(!m_sample && (!record.hasPayload || record.payloadFile));
    m_import->setText(record.payloadFile ? tr("Replace file") : tr("Import file"));
    m_export->setVisible(!m_sample && record.payloadFile);
    m_delete->setVisible(!m_sample);
    m_console->setVisible(validConsoleUrl(record.consoleUrl));
    m_metadata->setText(facts.join(QLatin1Char('\n')));

    QStringList rotation;
    rotation.append(record.rotationDays > 0 ? tr("Rotate every   %n day(s)", nullptr, record.rotationDays)
                                            : tr("Rotate every   No interval set"));
    rotation.append(tr("Last rotated   %1").arg(record.rotated.isEmpty() ? tr("No date recorded") : record.rotated));
    const auto due = nextDue(record);
    rotation.append(tr("Next due   %1").arg(due.isValid() ? due.toString(Qt::ISODate) : tr("No date set")));
    for (const auto& finding : findings) {
        if (finding.record == record.id) {
            rotation.append(findingText(finding));
        }
    }
    if (!record.review.isEmpty()) {
        rotation.append(record.review);
    }
    m_rotation->setText(rotation.join(QLatin1Char('\n')));
    m_notes->setText(record.notes.isEmpty() ? tr("No notes for this credential.") : record.notes);
}

void InspectorPane::setRevealed(const QString& value)
{
    m_secret->setText(value);
    m_reveal->setText(tr("Hide"));
}

void InspectorPane::setOtpText(const QString& text)
{
    wipeText(m_otpCode, text);
    m_otpCode->setVisible(!text.isEmpty());
}

void InspectorPane::mask()
{
    stopCountdown();
    // The label holds the only reference to a revealed value, so this overwrites that buffer in place.
    wipeText(m_secret, QString(8, QChar(0x2022)));
    wipeText(m_otpCode);
    m_otpCode->hide();
    m_reveal->setText(tr("Reveal"));
}

void InspectorPane::setStatus(const QString& text)
{
    m_status->setText(text);
}

void InspectorPane::startCountdown(int durationMs)
{
    stopCountdown();
    m_countdownBar->setRange(0, 1000);
    m_countdownBar->setValue(1000);
    m_countdownBar->setVisible(true);
    if (!animationsEnabled()) {
        return;
    }
    m_countdownAnim = new QVariantAnimation(this);
    m_countdownAnim->setDuration(durationMs);
    m_countdownAnim->setStartValue(1000);
    m_countdownAnim->setEndValue(0);
    connect(m_countdownAnim, &QVariantAnimation::valueChanged, this, [this](const QVariant& value) {
        m_countdownBar->setValue(value.toInt());
    });
    connect(m_countdownAnim, &QVariantAnimation::finished, this, [this] { m_countdownBar->setVisible(false); });
    m_countdownAnim->start();
}

void InspectorPane::stopCountdown()
{
    if (m_countdownAnim) {
        m_countdownAnim->stop();
        m_countdownAnim->deleteLater();
        m_countdownAnim = nullptr;
    }
    m_countdownBar->setVisible(false);
}

void InspectorPane::showRotationTab()
{
    m_tabs->setCurrentIndex(1);
    m_tabs->setFocus();
}
} // namespace ProjectVault
