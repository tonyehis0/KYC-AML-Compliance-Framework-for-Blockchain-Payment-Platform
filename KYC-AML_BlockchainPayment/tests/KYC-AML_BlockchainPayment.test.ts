import { describe, it, expect, beforeEach } from 'vitest';
import { Clarinet, Tx, Chain, Account, types } from '@hirosystems/clarinet-js-sdk';

const contractName = 'kyc-aml-compliance';

describe('KYC/AML Compliance Framework Tests', () => {
  let chain;
  let accounts;
  let deployer, user1, user2, officer1, officer2;

  beforeEach(() => {
    chain = new Chain();
    accounts = chain.getAccounts();
    deployer = accounts.get('deployer');
    user1 = accounts.get('wallet_1');
    user2 = accounts.get('wallet_2');
    officer1 = accounts.get('wallet_3');
    officer2 = accounts.get('wallet_4');
  });

  describe('Administrative Functions', () => {
    it('should allow owner to add compliance officer', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('senior-officer'),
            types.uint(255)
          ],
          deployer.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);
    });

    it('should reject non-owner adding compliance officer', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('senior-officer'),
            types.uint(255)
          ],
          user1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(100)); // ERR-OWNER-ONLY
    });

    it('should update compliance settings', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'update-compliance-settings',
          [
            types.bool(true),
            types.uint(31536000) // 1 year
          ],
          deployer.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);
    });

    it('should add risk assessment rule', () => {
      // First add compliance officer
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('risk-analyst'),
            types.uint(127)
          ],
          deployer.address
        )
      ]);

      // Then add risk rule
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-risk-rule',
          [
            types.uint(1),
            types.ascii('high-amount-rule'),
            types.uint(30),
            types.ascii('Flags transactions above 100 STX')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);
    });
  });

  describe('KYC Verification Functions', () => {
    beforeEach(() => {
      // Add compliance officer for each test
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('kyc-officer'),
            types.uint(255)
          ],
          deployer.address
        )
      ]);
    });

    it('should submit KYC verification successfully', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(2), // Enhanced verification
            types.ascii('USA'),
            types.ascii('abc123def456') // Document hash
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectUint(2);
    });

    it('should reject KYC submission from unauthorized user', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(2),
            types.ascii('USA'),
            types.ascii('abc123def456')
          ],
          user2.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(101)); // ERR-NOT-AUTHORIZED
    });

    it('should update verification level', () => {
      // First submit KYC
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(1), // Basic verification
            types.ascii('USA'),
            types.ascii('abc123def456')
          ],
          officer1.address
        )
      ]);

      // Then update verification level
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'update-verification-level',
          [
            types.principal(user1.address),
            types.uint(3) // Premium verification
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);
    });

    it('should get verification status', () => {
      // First submit KYC
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(2),
            types.ascii('CAN'),
            types.ascii('def789ghi012')
          ],
          officer1.address
        )
      ]);

      // Then check status
      const result = chain.callReadOnlyFn(
        contractName,
        'get-verification-status',
        [types.principal(user1.address)],
        deployer.address
      );

      const status = result.result.expectOk().expectTuple();
      expect(status['verification-level']).toStrictEqual(types.uint(2));
      expect(status['is-verified']).toStrictEqual(types.bool(true));
    });

    it('should return error for non-existent user', () => {
      const result = chain.callReadOnlyFn(
        contractName,
        'get-verification-status',
        [types.principal(user1.address)],
        deployer.address
      );

      result.result.expectErr(types.uint(102)); // ERR-USER-NOT-FOUND
    });
  });

  describe('Transaction Processing and AML Monitoring', () => {
    beforeEach(() => {
      // Setup: Add officer and verify users
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('aml-officer'),
            types.uint(255)
          ],
          deployer.address
        )
      ]);

      // Verify user1 with enhanced level
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(2), // Enhanced
            types.ascii('USA'),
            types.ascii('user1hash123')
          ],
          officer1.address
        )
      ]);

      // Verify user2 with basic level
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user2.address),
            types.uint(1), // Basic
            types.ascii('CAN'),
            types.ascii('user2hash456')
          ],
          officer1.address
        )
      ]);
    });

    it('should process valid transaction successfully', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'process-transaction',
          [
            types.principal(user1.address),
            types.principal(user2.address),
            types.uint(5000000), // 5 STX
            types.ascii('payment')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectUint(0); // First transaction ID
    });

    it('should reject transaction from unverified user', () => {
      const unverifiedUser = accounts.get('wallet_5');
      
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'process-transaction',
          [
            types.principal(unverifiedUser.address),
            types.principal(user1.address),
            types.uint(1000000),
            types.ascii('payment')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(102)); // ERR-USER-NOT-FOUND
    });

    it('should reject zero amount transaction', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'process-transaction',
          [
            types.principal(user1.address),
            types.principal(user2.address),
            types.uint(0),
            types.ascii('payment')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(108)); // ERR-INVALID-AMOUNT
    });

    it('should reject transaction exceeding daily limit', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'process-transaction',
          [
            types.principal(user2.address), // Basic level user (10 STX limit)
            types.principal(user1.address),
            types.uint(20000000), // 20 STX (exceeds basic limit)
            types.ascii('payment')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(105)); // ERR-TRANSACTION-LIMIT-EXCEEDED
    });

    it('should check transaction eligibility', () => {
      const result = chain.callReadOnlyFn(
        contractName,
        'check-transaction-eligibility',
        [
          types.principal(user1.address),
          types.principal(user2.address),
          types.uint(10000000) // 10 STX
        ],
        deployer.address
      );

      const eligibility = result.result.expectOk().expectTuple();
      expect(eligibility['eligible']).toStrictEqual(types.bool(true));
    });
  });

  describe('Blacklist Management', () => {
    beforeEach(() => {
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('security-officer'),
            types.uint(255)
          ],
          deployer.address
        )
      ]);
    });

    it('should add address to blacklist', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-to-blacklist',
          [
            types.principal(user1.address),
            types.ascii('Suspicious activity detected'),
            types.uint(3) // High severity
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);
    });

    it('should check if address is blacklisted', () => {
      // First add to blacklist
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-to-blacklist',
          [
            types.principal(user1.address),
            types.ascii('Money laundering suspicion'),
            types.uint(5)
          ],
          officer1.address
        )
      ]);

      // Then check if blacklisted
      const result = chain.callReadOnlyFn(
        contractName,
        'is-blacklisted',
        [types.principal(user1.address)],
        deployer.address
      );

      result.result.expectBool(true);
    });

    it('should remove address from blacklist', () => {
      // Add to blacklist first
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-to-blacklist',
          [
            types.principal(user1.address),
            types.ascii('False positive'),
            types.uint(1)
          ],
          officer1.address
        )
      ]);

      // Then remove from blacklist
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'remove-from-blacklist',
          [types.principal(user1.address)],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectOk().expectBool(true);

      // Verify removal
      const result = chain.callReadOnlyFn(
        contractName,
        'is-blacklisted',
        [types.principal(user1.address)],
        deployer.address
      );

      result.result.expectBool(false);
    });

    it('should reject blacklist operations from unauthorized user', () => {
      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-to-blacklist',
          [
            types.principal(user2.address),
            types.ascii('Unauthorized attempt'),
            types.uint(1)
          ],
          user1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(101)); // ERR-NOT-AUTHORIZED
    });
  });

  describe('Read-Only Functions and Statistics', () => {
    beforeEach(() => {
      // Setup basic data
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('data-analyst'),
            types.uint(127)
          ],
          deployer.address
        )
      ]);

      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(2),
            types.ascii('GBR'),
            types.ascii('gbrhash789')
          ],
          officer1.address
        )
      ]);
    });

    it('should get user profile', () => {
      const result = chain.callReadOnlyFn(
        contractName,
        'get-user-profile',
        [types.principal(user1.address)],
        deployer.address
      );

      const profile = result.result.expectSome().expectTuple();
      expect(profile['verification-level']).toStrictEqual(types.uint(2));
      expect(profile['country-code']).toStrictEqual(types.ascii('GBR'));
      expect(profile['compliance-status']).toStrictEqual(types.bool(true));
    });

    it('should get compliance statistics', () => {
      const result = chain.callReadOnlyFn(
        contractName,
        'get-compliance-stats',
        [],
        deployer.address
      );

      const stats = result.result.expectOk().expectTuple();
      expect(stats['compliance-enabled']).toStrictEqual(types.bool(true));
      // total-users should be at least 1 from setup
      expect(stats['total-users']).toStrictEqual(types.uint(1));
    });

    it('should return none for non-existent user profile', () => {
      const nonExistentUser = accounts.get('wallet_6');
      
      const result = chain.callReadOnlyFn(
        contractName,
        'get-user-profile',
        [types.principal(nonExistentUser.address)],
        deployer.address
      );

      result.result.expectNone();
    });

    it('should get blacklist entry details', () => {
      // Add user to blacklist first
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-to-blacklist',
          [
            types.principal(user2.address),
            types.ascii('Test blacklist entry'),
            types.uint(2)
          ],
          officer1.address
        )
      ]);

      const result = chain.callReadOnlyFn(
        contractName,
        'get-blacklist-entry',
        [types.principal(user2.address)],
        deployer.address
      );

      const entry = result.result.expectSome().expectTuple();
      expect(entry['reason']).toStrictEqual(types.ascii('Test blacklist entry'));
      expect(entry['severity']).toStrictEqual(types.uint(2));
      expect(entry['added-by']).toStrictEqual(types.principal(officer1.address));
    });
  });

  describe('Edge Cases and Error Handling', () => {
    it('should handle multiple compliance officers', () => {
      const blocks = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('senior-officer'),
            types.uint(255)
          ],
          deployer.address
        ),
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer2.address),
            types.ascii('junior-officer'),
            types.uint(127)
          ],
          deployer.address
        )
      ]);

      blocks.receipts[0].result.expectOk().expectBool(true);
      blocks.receipts[1].result.expectOk().expectBool(true);
    });

    it('should handle invalid verification levels', () => {
      chain.mineBlock([
        Tx.contractCall(
          contractName,
          'add-compliance-officer',
          [
            types.principal(officer1.address),
            types.ascii('test-officer'),
            types.uint(255)
          ],
          deployer.address
        )
      ]);

      const block = chain.mineBlock([
        Tx.contractCall(
          contractName,
          'submit-kyc-verification',
          [
            types.principal(user1.address),
            types.uint(10), // Invalid level (> 3)
            types.ascii('USA'),
            types.ascii('invalidhash')
          ],
          officer1.address
        )
      ]);

      block.receipts[0].result.expectErr(types.uint(108)); // ERR-INVALID-AMOUNT
    });

    it('should handle empty transaction history lookup', () => {
      const result = chain.callReadOnlyFn(
        contractName,
        'get-transaction',
        [
          types.principal(user1.address),
          types.uint(999) // Non-existent transaction ID
        ],
        deployer.address
      );

      result.result.expectNone();
    });
  });
});