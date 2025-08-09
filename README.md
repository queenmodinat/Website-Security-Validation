# Website Security Validation Smart Contract

A decentralized smart contract system for validating website security, reporting suspicious domains, and maintaining a community-driven security registry on the Stacks blockchain.

## Overview

This smart contract enables domain owners to register their websites as verified secure domains while allowing validators to report suspicious or malicious websites. The system uses economic incentives through staking mechanisms to ensure accurate reporting and prevent spam.

## Key Features

- **Domain Verification**: Register domains with security certificates and stake requirements
- **Threat Reporting**: Community-driven suspicious domain reporting system
- **Validator Network**: Stake-based validator system with reputation scoring
- **Economic Security**: Collateral requirements prevent false reporting
- **Administrative Controls**: Configurable security levels and system management

## Core Components

### Data Structures

1. **Verified Domains** (`verified_domains`)
   - Stores registered secure domains with verification status
   - Tracks domain owners, risk ratings, and audit history
   - Requires staking for registration

2. **Flagged Domains** (`flagged_domains`)
   - Registry of reported suspicious/malicious domains
   - Contains evidence, risk scores, and review status
   - Tracks reporters and affected user counts

3. **Validator Registry** (`validator_registry`)
   - Network of validators who can review reports
   - Maintains reputation scores and accuracy rates
   - Requires minimum stake to participate

4. **Validator Statistics** (`validator_stats`)
   - Detailed performance metrics per validator
   - Tracks successful reports and activity patterns
   - Used for reputation calculations

5. **Domain Audit Log** (`domain_audit_log`)
   - Historical audit records for domains
   - Security scores and compliance tracking
   - Auditor identification and frequency data

### System Parameters

- **Minimum Stake**: 1,000,000 microSTX base requirement
- **Cooldown Period**: 24 hours between validator actions
- **Reputation Threshold**: 50 points minimum for reporting
- **Evidence Limit**: 500 character maximum for reports

## Main Functions

### Domain Registration
```clarity
(register_verified_domain domain_name certificate_type)
```
- Registers a domain as verified secure
- Requires admin privileges and stake deposit
- Creates verification record with certificate type

### Threat Reporting
```clarity
(report_suspicious_domain domain_name evidence risk_score)
```
- Reports suspicious domains with evidence
- Requires validator status and reputation threshold
- Enforces cooldown periods between reports

### Validator Operations
```clarity
(join_validator_network stake_amount)
(confirm_domain_report domain_name is_confirmed)
```
- Join validator network with stake deposit
- Review and confirm/reject domain reports
- Affects domain risk ratings and validator reputation

### Administrative Functions
```clarity
(update_security_level new_tier)
(set_system_status active_state)
(transfer_admin_rights new_admin)
```
- Adjust system security requirements
- Enable/disable system operations
- Transfer administrative control

## Usage Examples

### Registering a Secure Domain
1. Ensure sufficient STX balance for staking
2. Call `register_verified_domain` with domain name and certificate type
3. Stake is locked until domain is removed from system

### Reporting a Suspicious Domain
1. Join validator network by staking minimum amount
2. Build reputation through accurate reports
3. Submit reports with detailed evidence and risk assessment
4. Wait for cooldown period between reports

### Validating Reports
1. Become a validator with sufficient stake
2. Review pending domain reports
3. Confirm or reject reports based on evidence
4. Earn reputation for accurate assessments

## Security Considerations

- **Economic Security**: Staking requirements prevent spam and false reporting
- **Reputation System**: Validators build trust through accurate reporting history
- **Cooldown Periods**: Prevent rapid-fire attacks and gaming
- **Admin Controls**: System can be paused for emergency situations
- **Input Validation**: All inputs are sanitized and validated

## Error Handling

The contract includes comprehensive error codes:
- `UNAUTHORIZED_ACCESS`: Insufficient permissions
- `INSUFFICIENT_STAKE_ERROR`: Below minimum staking requirement
- `DUPLICATE_RECORD_ERROR`: Domain already registered
- `COOLDOWN_PERIOD_ERROR`: Action attempted too soon
- `INVALID_DOMAIN_FORMAT`: Domain name validation failed

## Getting Started

1. Deploy the contract to Stacks blockchain
2. Initialize with `setup_contract` function
3. Configure security levels and system parameters
4. Begin registering domains and onboarding validators

