-- An optional expiry for a commissioned token (qits-3509).
--
-- V9 left idp_token without one on purpose: deleting the row is the revocation. That stays true.
-- This column is a backstop for an owner that dies before it deletes, such as a qits-release step
-- whose lease ended while the service was down: the owner states `expiresIn` at commission time,
-- and from `expires_at` on introspection refuses the token like a deleted one. The check is lazy,
-- as for idp_session: the row stays until its owner deletes it.
--
-- Nullable, and null is what every existing row says: no expiry, exactly as before.

alter table idp_token add column expires_at timestamptz;
