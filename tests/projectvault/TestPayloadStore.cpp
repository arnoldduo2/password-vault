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
#include <QTemporaryDir>
#include <QTest>

class TestPayloadStore : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void readsOnlyTheExpectedVaultAndEntry();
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

QTEST_GUILESS_MAIN(TestPayloadStore)
#include "TestPayloadStore.moc"
