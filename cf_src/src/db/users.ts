/**
 * Deleting a user, for good.
 *
 * Upstream (src/db/models/user.rs:509) removes the account and everything
 * that belongs to it. The database has no cascading deletes, so the rows have
 * to be removed one table at a time, children first.
 *
 * The deletions are one batch, so the account cannot end up half deleted: if
 * one of the statements fails, none of them is applied.
 */
import { and, eq, isNull } from 'drizzle-orm';
import type { Database } from '../db';
import {
  attachments,
  authRequests,
  archives,
  ciphers,
  ciphersCollections,
  devices,
  emergencyAccess,
  event,
  favorites,
  folders,
  foldersCiphers,
  groupsUsers,
  invitations,
  sends,
  twofactor,
  twofactorDuoCtx,
  twofactorIncomplete,
  users,
  usersCollections,
  usersOrganizations,
  ssoAuth,
  ssoUsers,
} from './schema';
import { MEMBERSHIP_STATUS_CONFIRMED, MEMBERSHIP_TYPE_OWNER } from './membership';

/** Why a user could not be deleted. */
export type DeleteUserError =
  | { kind: 'last-owner' }
  | { kind: 'not-found' };

/**
 * Whether the user is the only confirmed owner of one of their organizations.
 *
 * Upstream refuses to delete such a user (src/db/models/user.rs:511), because
 * the organization would be left without an owner.
 */
export async function isLastOwner(db: Database, userId: string): Promise<boolean> {
  const memberships = await db.select({
    organizationId: usersOrganizations.organizationId,
    type: usersOrganizations.type,
    status: usersOrganizations.status,
  })
    .from(usersOrganizations)
    .where(and(
      eq(usersOrganizations.userId, userId),
      eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
    ))
    .all();

  for (const membership of memberships) {
    if (membership.type !== MEMBERSHIP_TYPE_OWNER) continue;

    const owners = await db.select({ id: usersOrganizations.id })
      .from(usersOrganizations)
      .where(and(
        eq(usersOrganizations.organizationId, membership.organizationId),
        eq(usersOrganizations.type, MEMBERSHIP_TYPE_OWNER),
        eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
      ))
      .all();

    if (owners.length <= 1) return true;
  }

  return false;
}

/**
 * Remove a user and everything that belongs to them.
 *
 * The caller checks the owner rule first and the password where one is
 * needed; this only removes the data.
 *
 * The order matters: the rows that point at other rows have to go before the
 * rows they point at, or the database refuses the deletion.
 */
export async function deleteUser(db: Database, userId: string): Promise<void> {
  const user = await db.select({ id: users.id, email: users.email })
    .from(users).where(eq(users.id, userId)).get();
  if (!user) return;

  const email = user.email ?? '';

  // The user's own items. Only personal ones: an organization keeps its own.
  const personalCiphers = await db.select({ id: ciphers.id })
    .from(ciphers)
    .where(and(eq(ciphers.userId, userId), isNull(ciphers.organizationId)))
    .all();
  const personalCipherIds = personalCiphers.map((cipher) => cipher.id);
  // The folders the user has, so the items filed in them go too.
  const ownFolders = await db.select({ id: folders.id })
    .from(folders).where(eq(folders.userId, userId)).all();
  const ownFolderIds = ownFolders.map((folder) => folder.id);

  // The groups the user is in, so their group memberships go.
  const ownGroups = await db.select({ groupId: groupsUsers.groupId })
    .from(groupsUsers).where(eq(groupsUsers.userId, userId)).all();
  const ownGroupIds = ownGroups.map((group) => group.groupId);

  // The statements that remove the user, in the order they have to run: the
  // rows that point at other rows go before the rows they point at.
  //
  // The list starts with the statements that always run, so it is never
  // empty.
  const [first, ...rest] = [
    db.delete(twofactor).where(eq(twofactor.userId, userId)),
    db.delete(twofactorIncomplete).where(eq(twofactorIncomplete.userId, userId)),
    db.delete(twofactorDuoCtx).where(eq(twofactorDuoCtx.userId, userId)),
    db.delete(devices).where(eq(devices.userId, userId)),
    db.delete(usersOrganizations).where(eq(usersOrganizations.userId, userId)),
    db.delete(sends).where(eq(sends.userId, userId)),
    db.delete(authRequests).where(eq(authRequests.userId, userId)),
    db.delete(ssoAuth).where(eq(ssoAuth.userId, userId)),
    db.delete(ssoUsers).where(eq(ssoUsers.userId, userId)),
    db.delete(archives).where(eq(archives.userId, userId)),
    db.delete(usersCollections).where(eq(usersCollections.userId, userId)),
    db.delete(favorites).where(eq(favorites.userId, userId)),

    // The links between items and folders or collections.
    ...personalCipherIds.map((cipherId) =>
      db.delete(foldersCiphers).where(eq(foldersCiphers.cipherId, cipherId))),
    ...personalCipherIds.map((cipherId) =>
      db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipherId))),
    ...ownFolderIds.map((folderId) =>
      db.delete(foldersCiphers).where(eq(foldersCiphers.folderId, folderId))),

    // The items themselves, and the favorites that pointed at them.
    ...personalCipherIds.map((cipherId) =>
      db.delete(favorites).where(eq(favorites.cipherId, cipherId))),

    // The attachments of those items. Upstream reaches them through the same
    // chain (src/db/models/cipher.rs:607), and its attachments table has no
    // uploader column: a row points at the item, not at whoever uploaded it,
    // so deleting a user never takes another user's item with it. The files in
    // R2 are removed by the caller, which has the bucket to reach (see
    // `deleteUserFiles`).
    ...personalCipherIds.map((cipherId) =>
      db.delete(attachments).where(eq(attachments.cipherId, cipherId))),
    ...personalCipherIds.map((cipherId) =>
      db.delete(ciphers).where(eq(ciphers.id, cipherId))),

    // The user's folders, and the group memberships that go with them.
    ...ownFolderIds.map((folderId) => db.delete(folders).where(eq(folders.id, folderId))),
    ...ownGroupIds.map((groupId) =>
      db.delete(groupsUsers).where(and(
        eq(groupsUsers.groupId, groupId),
        eq(groupsUsers.userId, userId),
      ))),

    // The emergency access the user granted, and the one they were given.
    db.delete(emergencyAccess).where(eq(emergencyAccess.grantorId, userId)),
    db.delete(emergencyAccess).where(eq(emergencyAccess.granteeId, userId)),
    db.delete(emergencyAccess).where(eq(emergencyAccess.email, email)),

    // The event log. Upstream's event table has no foreign keys, so it keeps
    // the entries of a deleted user; here the column is nullable, so the
    // entries stay but stop pointing at an account that is gone.
    db.update(event).set({ userId: null }).where(eq(event.userId, userId)),

    // The invitations this user sent, and the ones sent to their address.
    db.delete(invitations).where(eq(invitations.inviterId, userId)),
    db.delete(invitations).where(eq(invitations.email, email)),

    // And the user themselves.
    db.delete(users).where(eq(users.id, userId)),
  ];

  await db.batch([first, ...rest]);
}

/**
 * Remove the files in R2 that belong to a user about to be deleted: the
 * attachments of their personal items and the files of their file Sends.
 *
 * Called before `deleteUser`, while the rows still point at the file ids.
 * A failure is logged and does not stop the deletion; the database is the
 * source of truth and a stray file is harmless.
 */
export async function deleteUserFiles(env: { R2: R2Bucket }, db: Database, userId: string): Promise<void> {
  const personalCiphers = await db.select({ id: ciphers.id })
    .from(ciphers)
    .where(and(eq(ciphers.userId, userId), isNull(ciphers.organizationId)))
    .all();

  for (const cipher of personalCiphers) {
    const rows = await db.select({ id: attachments.id }).from(attachments)
      .where(eq(attachments.cipherId, cipher.id)).all();
    for (const row of rows) {
      await env.R2.delete(`${cipher.id}/${row.id}`).catch((error: unknown) => {
        console.error(JSON.stringify({ event: 'attachment_file_delete_failed', cipherId: cipher.id, attachmentId: row.id, error: String(error) }));
      });
    }
  }

  const userSends = await db.select({ uuid: sends.uuid, type: sends.type, data: sends.data })
    .from(sends).where(eq(sends.userId, userId)).all();
  for (const send of userSends) {
    if (send.type !== 1 || !send.data) continue;
    let fileId: string | undefined;
    try {
      const parsed = JSON.parse(send.data) as { id?: string };
      fileId = typeof parsed.id === 'string' ? parsed.id : undefined;
    } catch {
      fileId = undefined;
    }
    if (!fileId) continue;
    await env.R2.delete(`${send.uuid}/${fileId}`).catch((error: unknown) => {
      console.error(JSON.stringify({ event: 'send_file_delete_failed', sendId: send.uuid, error: String(error) }));
    });
  }
}
