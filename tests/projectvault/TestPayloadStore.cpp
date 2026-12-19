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
};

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

QTEST_GUILESS_MAIN(TestPayloadStore)
#include "TestPayloadStore.moc"
