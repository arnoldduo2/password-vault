/*
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include "projectvault/PayloadStore.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/Group.h"
#include "crypto/Crypto.h"
#include "format/KeePass2Writer.h"
#include "keys/CompositeKey.h"
#include "keys/PasswordKey.h"

#include <QDate>
#include <QDir>
#include <QFile>
#include <QSet>
#include <QTemporaryDir>
#include <QTest>

class TestPayloadStore : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void readsOnlyTheExpectedVaultAndEntry();
    void sharedVaultChecksDigestAndGeneration();
    void reuseGroupsHoldOnlyRecordIds();
    void sharedVaultKeepsPreviousPasswords();
    void payloadKeepsPreviousPasswords();
};

namespace
{
QStringList valuesOf(const std::optional<QVector<ProjectVault::PreviousValue>>& previous)
{
    if (!previous) {
        return {QStringLiteral("unreadable")};
    }
    QStringList values;
    for (const auto& item : *previous) {
        if (item.until != QDate::currentDate().toString(Qt::ISODate)) {
            return {QStringLiteral("wrong date")};
        }
        values.append(item.value);
    }
    return values;
}

QString password(int number)
{
    return QStringLiteral("synthetic-\"old\"-%1").arg(number);
}

bool holdsPlainText(const QString& path)
{
    QFile file(path);
    return !file.open(QIODevice::ReadOnly) || file.readAll().contains("synthetic-");
}
} // namespace

void TestPayloadStore::initTestCase()
{
    QVERIFY(Crypto::init());
}

void TestPayloadStore::readsOnlyTheExpectedVaultAndEntry()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QDir directory(temporary.path());
    const ProjectVault::PayloadReference target{QUuid::createUuid(), QUuid::createUuid()};
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("synthetic-fixture-passphrase")));

    Database fixture;
    fixture.rootGroup()->setUuid(target.vaultId);
    QVERIFY(fixture.setKey(key));
    auto* entry = new Entry();
    entry->setUuid(target.entryId);
    entry->setPassword(QStringLiteral("synthetic-placeholder"));
    entry->setGroup(fixture.rootGroup());
    const auto path = directory.filePath(target.vaultId.toString(QUuid::WithoutBraces) + QStringLiteral(".kdbx"));
    KeePass2Writer writer;
    QVERIFY(writer.writeDatabase(path, &fixture));

    const auto password = ProjectVault::readPayloadPassword(directory, target, key);
    QVERIFY(password.has_value());
    QCOMPARE(*password, QStringLiteral("synthetic-placeholder"));

    const ProjectVault::PayloadReference wrongEntry{target.vaultId, QUuid::createUuid()};
    QVERIFY(!ProjectVault::readPayloadPassword(directory, wrongEntry, key));
    QVERIFY(!ProjectVault::readPayloadPassword(directory, target, {}));

    auto wrongKey = QSharedPointer<CompositeKey>::create();
    wrongKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("another-synthetic-passphrase")));
    QVERIFY(!ProjectVault::readPayloadPassword(directory, target, wrongKey));

    fixture.rootGroup()->setUuid(QUuid::createUuid());
    QVERIFY(writer.writeDatabase(path, &fixture));
    QVERIFY(!ProjectVault::readPayloadPassword(directory, target, key));
}

void TestPayloadStore::sharedVaultChecksDigestAndGeneration()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QDir directory(temporary.path());
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("synthetic-catalog-passphrase")));
    auto wrongKey = QSharedPointer<CompositeKey>::create();
    wrongKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("another-synthetic-passphrase")));
    const auto entry = ProjectVault::payloadForRecord(QUuid::createUuid()).entryId;

    const auto staged = ProjectVault::stageSharedPassword(
        directory, {}, entry, key, QStringLiteral("synthetic-shared-placeholder"), false);
    QVERIFY(staged.has_value());
    QCOMPARE(staged->digest.size(), 32);
    QVERIFY(ProjectVault::validSharedVaultName(QFileInfo(ProjectVault::sharedVaultPath(directory, staged->generation)).fileName()));
    QVERIFY(!ProjectVault::validSharedVaultName(QStringLiteral("standard-not-a-uuid.kdbx")));
    QCOMPARE(ProjectVault::readSharedPassword(directory, *staged, entry, key), QStringLiteral("synthetic-shared-placeholder"));
    QVERIFY(ProjectVault::verifySharedEntry(directory, *staged, entry, key));
    QVERIFY(!ProjectVault::readSharedPassword(directory, *staged, entry, wrongKey));
    QVERIFY(!ProjectVault::stageSharedRemoval(directory, *staged, entry, wrongKey));

    // A copied generation file fails the generation identity check even with the right digest.
    const ProjectVault::SharedVaultReference swapped{QUuid::createUuid(), staged->digest};
    QVERIFY(QFile::copy(ProjectVault::sharedVaultPath(directory, staged->generation),
                        ProjectVault::sharedVaultPath(directory, swapped.generation)));
    QVERIFY(!ProjectVault::readSharedPassword(directory, swapped, entry, key));

    // A digest that does not match the catalog fails closed.
    auto wrongDigest = *staged;
    wrongDigest.digest[0] = static_cast<char>(wrongDigest.digest[0] ^ 0x01);
    QVERIFY(!ProjectVault::readSharedPassword(directory, wrongDigest, entry, key));

    ProjectVault::removeStaleSharedVaults(directory, staged->generation);
    QVERIFY(!QFile::exists(ProjectVault::sharedVaultPath(directory, swapped.generation)));
    QVERIFY(QFile::exists(ProjectVault::sharedVaultPath(directory, staged->generation)));
}

void TestPayloadStore::reuseGroupsHoldOnlyRecordIds()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QDir directory(temporary.path());
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("synthetic-catalog-passphrase")));
    auto wrongKey = QSharedPointer<CompositeKey>::create();
    wrongKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("synthetic-wrong-passphrase")));

    // a and b share a value, c differs, d is a file, e has no entry.
    const auto a = QUuid::createUuid();
    const auto b = QUuid::createUuid();
    const auto c = QUuid::createUuid();
    const auto d = QUuid::createUuid();
    const auto e = QUuid::createUuid();
    auto vault = ProjectVault::stageSharedPassword(directory, {}, ProjectVault::payloadForRecord(a).entryId, key,
                                                   QStringLiteral("synthetic-same"), false);
    QVERIFY(vault.has_value());
    vault = ProjectVault::stageSharedPassword(directory, *vault, ProjectVault::payloadForRecord(b).entryId, key,
                                              QStringLiteral("synthetic-same"), false);
    QVERIFY(vault.has_value());
    vault = ProjectVault::stageSharedPassword(directory, *vault, ProjectVault::payloadForRecord(c).entryId, key,
                                              QStringLiteral("synthetic-other"), false);
    QVERIFY(vault.has_value());
    vault = ProjectVault::stageSharedFile(directory, *vault, ProjectVault::payloadForRecord(d).entryId, key,
                                          QByteArrayLiteral("synthetic-same"), false);
    QVERIFY(vault.has_value());

    const auto groups = ProjectVault::sharedReuseGroups(directory, *vault, {a, b, c, d, e}, key);
    QVERIFY(groups.has_value());
    QCOMPARE(groups->size(), 1);
    QCOMPARE(QSet<QUuid>(groups->first().cbegin(), groups->first().cend()), (QSet<QUuid>{a, b}));
    // Two runs on the same data agree; a wrong key reads nothing; no ids means no vault access at all.
    QCOMPARE(ProjectVault::sharedReuseGroups(directory, *vault, {c, a, b}, key)->size(), 1);
    QVERIFY(!ProjectVault::sharedReuseGroups(directory, *vault, {a, b}, wrongKey).has_value());
    QVERIFY(ProjectVault::sharedReuseGroups(directory, {}, {}, wrongKey)->isEmpty());
}

void TestPayloadStore::sharedVaultKeepsPreviousPasswords()
{
    using namespace ProjectVault;
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QDir directory(temporary.path());
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-catalog-passphrase")));
    auto newKey = QSharedPointer<CompositeKey>::create();
    newKey->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-new-catalog-passphrase")));
    const auto login = payloadForRecord(QUuid::createUuid()).entryId;
    const auto other = payloadForRecord(QUuid::createUuid()).entryId;
    const auto imported = payloadForRecord(QUuid::createUuid()).entryId;

    auto vault = stageSharedPassword(directory, {}, login, key, password(0), false, true);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, key)), QStringList());
    for (int i = 1; i <= 6; ++i) {
        vault = stageSharedPassword(directory, *vault, login, key, password(i), true, true);
        QVERIFY(vault.has_value());
    }
    const QStringList lastFive{password(5), password(4), password(3), password(2), password(1)};
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, key)), lastFive);
    QCOMPARE(readSharedPassword(directory, *vault, login, key), password(6));
    QVERIFY(!holdsPlainText(sharedVaultPath(directory, vault->generation)));
    QVERIFY(!readSharedPrevious(directory, *vault, login, newKey));
    QVERIFY(!readSharedPrevious(directory, *vault, other, key));

    // The same value again adds nothing, and neither does a replacement that does not ask to keep the old one.
    vault = stageSharedPassword(directory, *vault, login, key, password(6), true, true);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, key)), lastFive);
    vault = stageSharedPassword(directory, *vault, login, key, password(7), true);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, key)), lastFive);

    // Every other kind of change writes the whole vault again and must carry the list.
    vault = stageSharedPassword(directory, *vault, other, key, QStringLiteral("synthetic-other"), false, true);
    QVERIFY(vault.has_value());
    vault = stageSharedPassword(directory, *vault, other, key, QStringLiteral("synthetic-changed"), true, true);
    QVERIFY(vault.has_value());
    vault = stageSharedPasswords(directory, *vault, {{imported, QStringLiteral("synthetic-import")}}, key);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, key)), lastFive);
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, imported, key)), QStringList());
    vault = stageSharedRemoval(directory, *vault, imported, key);
    QVERIFY(vault.has_value());
    vault = rekeySharedVault(directory, *vault, key, newKey);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, newKey)), lastFive);
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, other, newKey)),
             QStringList{QStringLiteral("synthetic-other")});

    // Going back to an earlier password: it is the current one now, so it leaves the list.
    vault = stageSharedPassword(directory, *vault, login, newKey, password(3), true, true);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, newKey)),
             (QStringList{password(7), password(5), password(4), password(2), password(1)}));

    // Deleting the entry deletes its list: an entry made again with the same id starts empty.
    vault = stageSharedRemoval(directory, *vault, login, newKey);
    QVERIFY(vault.has_value());
    QVERIFY(!readSharedPrevious(directory, *vault, login, newKey));
    vault = stageSharedPassword(directory, *vault, login, newKey, password(8), false, true);
    QVERIFY(vault.has_value());
    QCOMPARE(valuesOf(readSharedPrevious(directory, *vault, login, newKey)), QStringList());
}

void TestPayloadStore::payloadKeepsPreviousPasswords()
{
    using namespace ProjectVault;
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    const QDir directory(temporary.path());
    auto key = QSharedPointer<CompositeKey>::create();
    key->addKey(QSharedPointer<PasswordKey>::create(QStringLiteral("dummy-credential-passphrase")));
    const auto reference = payloadForRecord(QUuid::createUuid());
    const auto previous = [&](const PayloadReference& at) {
        QByteArray digest;
        return verifyPayload(directory, at, key, &digest) ? readPayloadPrevious(directory, at, key, digest) : std::nullopt;
    };

    QVERIFY(writePayloadPassword(directory, reference, key, password(0), false, true));
    QCOMPARE(valuesOf(previous(reference)), QStringList());
    for (int i = 1; i <= 6; ++i) {
        QVERIFY(writePayloadPassword(directory, reference, key, password(i), true, true));
    }
    QStringList kept{password(5), password(4), password(3), password(2), password(1)};
    QCOMPARE(valuesOf(previous(reference)), kept);
    QVERIFY(writePayloadPassword(directory, reference, key, password(6), true, true));
    QVERIFY(writePayloadPassword(directory, reference, key, password(7), true));
    QCOMPARE(valuesOf(previous(reference)), kept);
    QVERIFY(!holdsPlainText(payloadPath(directory, reference)));
    QVERIFY(!readPayloadPrevious(directory, reference, key, QByteArray(32, 'x')));

    // The window writes a new file and then drops the old one: the list moves along, and the old file is not changed.
    const auto next = payloadForRecord(QUuid::createUuid());
    QVERIFY(writePayloadPassword(directory, next, key, password(8), false, true, reference));
    kept.prepend(password(7));
    kept.removeLast();
    QCOMPARE(valuesOf(previous(next)), kept);
    QCOMPARE(readPayloadPassword(directory, reference, key), password(7));
    // A replaced file that can't be read must not silently lose its list.
    const auto last = payloadForRecord(QUuid::createUuid());
    QVERIFY(!writePayloadPassword(directory, last, key, password(9), false, true, payloadForRecord(QUuid::createUuid())));

    const auto file = payloadForRecord(QUuid::createUuid());
    QVERIFY(writePayloadFile(directory, file, key, QByteArrayLiteral("synthetic-file"), false));
    QVERIFY(!previous(file));
}

QTEST_GUILESS_MAIN(TestPayloadStore)
#include "TestPayloadStore.moc"
