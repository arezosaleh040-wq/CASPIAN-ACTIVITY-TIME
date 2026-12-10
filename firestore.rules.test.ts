import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Security Rule Structural & Dirty-Dozen Invariant Verification
 * Verifies that every Dirty Dozen attack vector in security_spec.md has an explicit server-side guard in firestore.rules.
 */
describe('Dirty Dozen Firestore Rules Invariant Audit', () => {
  const rules = fs.readFileSync(path.resolve(process.cwd(), 'firestore.rules'), 'utf8');

  it('1. Blocks self-escalation on registration (forces APPROVED + member + 0 mins)', () => {
    expect(rules).toContain("incoming().status == 'APPROVED'");
    expect(rules).toContain("incoming().rankId == 'member'");
    expect(rules).toContain('incoming().totalApprovedMinutes == 0');
  });

  it('2. Blocks staff 
