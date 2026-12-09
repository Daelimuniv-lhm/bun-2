# Security Specification — 분실물 보관 및 기한 관리 (Lost & Found Ledger)

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` belongs strictly to a single verified user (`ownerId == request.auth.uid`, `email_verified == true`).
2. `itemId` must conform to `^[a-zA-Z0-9_\-]+$` with length 1–128.
3. Newly created items MUST begin with `status == '보관중'`, MUST NOT include `returnedAt`, and MUST use server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
4. Updates are strictly locked to the single state transition `'보관중' -> '반환 완료'`, modifying only `['status', 'updatedAt', 'returnedAt']`. Once `'반환 완료'`, the record is terminally locked against further updates.
5. Unauthenticated reads, unverified emails, cross-user queries (`allow list` without `existing().ownerId == request.auth.uid`), shadow/ghost fields, and oversized strings are unconditionally rejected.

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Create**: `request.auth == null` creating `/lost_items/item1`.
2. **Unverified Email Create**: `email_verified: false` creating `/lost_items/item1`.
3. **Identity Spoofing on Create**: `ownerId: "otherUserUid"` while signed in as `"userA"`.
4. **State Shortcutting on Create**: Creating with `status: "반환 완료"` directly instead of `"보관중"`.
5. **Shadow / Ghost Field Injection**: Creating with extra field `isAdmin: true` or `verified: true`.
6. **Oversized String Poisoning**: `itemName` with 101+ characters (exceeds `maxLength: 100`) or `foundLocation` with 121+ characters.
7. **Invalid Path Variable ID**: Document ID containing spaces, slashes, or >128 chars (`item$bad!`).
8. **Client-Forged Timestamp**: Setting `createdAt` to a past timestamp instead of `request.time`.
9. **Cross-User Read/List**: User B listing `/lost_items` without matching `ownerId == userB.uid` or reading `/lost_items/itemOfUserA`.
10. **Immutable Field Mutation on Update**: Updating `ownerId`, `itemName`, or `createdAt` during return action.
11. **Value Poisoning on Update**: Updating `status` to `"폐기"` (outside enum) or omitting `returnedAt`.
12. **Terminal State Re-Mutation**: Attempting to revert `status` from `"반환 완료"` back to `"보관중"` or update `updatedAt` after completion.
