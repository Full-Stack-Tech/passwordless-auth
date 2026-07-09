// SPDX-License-Identifier: AGPL-3.0-or-later

export type OrgType = "personal" | "team";
export type MembershipStatus = "active" | "invited" | "suspended";

export interface Org {
  id: string;
  slug: string;
  name: string;
  type: OrgType;
  createdBy: string;
  createdAt: number;
}

export interface Membership {
  id: string;
  orgId: string;
  userId: string;
  roleId: string;
  status: MembershipStatus;
  createdAt: number;
}

export interface Invite {
  id: string;
  orgId: string;
  email: string;
  roleId: string;
  expiresAt: number;
  invitedBy: string;
  acceptedAt: number | null;
  createdAt: number;
}

/** One org a user belongs to, with their effective role + resolved scopes. */
export interface OrgMembershipView {
  org: Org;
  roleKey: string;
  scopes: string[];
}

export interface MemberView {
  userId: string;
  roleKey: string;
  status: MembershipStatus;
  createdAt: number;
}

/** Minimal user shape ensurePersonalOrg needs — structurally matches the auth
 *  package's `User` without importing it (keeps this package dependency-free). */
export interface OrgUser {
  id: string;
  email: string;
  displayName?: string | null;
}
