;; Website Security Validation Smart Contract

;; Error codes
(define-constant UNAUTHORIZED_ACCESS (err u100))
(define-constant DUPLICATE_RECORD_ERROR (err u101))
(define-constant RECORD_NOT_FOUND_ERROR (err u102))
(define-constant SYSTEM_LOCKED_ERROR (err u103))
(define-constant INSUFFICIENT_STAKE_ERROR (err u104))
(define-constant COOLDOWN_PERIOD_ERROR (err u105))
(define-constant QUOTA_EXCEEDED_ERROR (err u106))
(define-constant TIMESTAMP_ERROR (err u107))
(define-constant INVALID_DOMAIN_FORMAT (err u400))
(define-constant INVALID_CERT_TYPE (err u401))
(define-constant INVALID_EVIDENCE_FORMAT (err u402))
(define-constant INVALID_RISK_SCORE (err u403))
(define-constant INVALID_SECURITY_TIER (err u404))
(define-constant INVALID_ADMIN_ADDRESS (err u405))

;; System constants
(define-constant COOLDOWN_PERIOD u86400) ;; 24 hours in seconds
(define-constant MINIMUM_STAKE_AMOUNT u1000000) ;; in microSTX
(define-constant REPUTATION_THRESHOLD u50)
(define-constant MAX_EVIDENCE_LENGTH u500)

;; Input validation functions
(define-private (validate-domain-format (domain_name (string-ascii 255)))
    (begin
        (asserts! (>= (len domain_name) u3) (err "Domain name too short"))  ;; Minimum length check
        (asserts! (<= (len domain_name) u255) (err "Domain name too long"))  ;; Maximum length check
        (asserts! (is-eq (index-of domain_name ".") none) (err "Invalid character: ."))  ;; No direct dots allowed
        (asserts! (is-eq (index-of domain_name "/") none) (err "Invalid character: /"))  ;; No direct slashes allowed
        (asserts! (is-eq (index-of domain_name " ") none) (err "Invalid character: space"))  ;; No spaces allowed
        (ok true)))

(define-private (validate-cert-type (certificate (string-ascii 50)))
    (begin
        (asserts! (>= (len certificate) u5) (err "Certificate type too short"))  ;; Minimum length check
        (asserts! (<= (len certificate) u50) (err "Certificate type too long"))  ;; Maximum length check
        (asserts! (is-eq (index-of certificate "<") none) (err "Invalid character: <"))  ;; No HTML-like characters
        (asserts! (is-eq (index-of certificate ">") none) (err "Invalid character: >"))
        (ok true)))

(define-private (validate-evidence-format (evidence (string-ascii 500)))
    (begin
        (asserts! (>= (len evidence) u10) (err "Evidence too short"))
        (asserts! (<= (len evidence) u500) (err "Evidence too long"))
        (asserts! (is-eq (index-of evidence "<") none) (err "Invalid character: <"))
        (asserts! (is-eq (index-of evidence ">") none) (err "Invalid character: >"))
        (ok true)))

(define-private (validate-risk-score (score uint))
    (begin
        (asserts! (>= score u1) (err "Risk score too low"))
        (asserts! (<= score u100) (err "Risk score too high"))
        (ok true)))

(define-private (validate-security-tier (tier uint))
    (begin
        (asserts! (>= tier u1) (err "Security tier too low"))
        (asserts! (<= tier u10) (err "Security tier too high"))
        (ok true)))

;; Administrative state variables
(define-data-var contract_admin principal tx-sender)
(define-data-var validation_fee uint u100)
(define-data-var min_confirmations uint u5)
(define-data-var security_level uint u1)
(define-data-var system_active bool false)

;; Primary data structures
(define-map verified_domains
    {domain_name: (string-ascii 255)}
    {
        domain_owner: principal,
        verification_status: (string-ascii 20),
        created_at: uint,
        risk_rating: uint,
        violation_count: uint,
        staked_amount: uint,
        last_audit_time: uint,
        certificate_type: (string-ascii 50)
    })

(define-map flagged_domains
    {domain_name: (string-ascii 255)}
    {
        reporter: principal,
        reported_at: uint,
        evidence: (string-ascii 500),
        review_status: (string-ascii 20),
        risk_score: uint,
        affected_users: uint
    })

(define-map validator_stats
    {validator_address: principal, reviewed_domain: (string-ascii 255)}
    {
        reports_submitted: uint,
        last_activity_time: uint,
        reputation_score: uint,
        staked_funds: uint,
        successful_reports: uint
    })

(define-map domain_audit_log
    {domain_name: (string-ascii 255)}
    {
        audit_frequency: uint,
        last_audit_time: uint,
        auditor_address: principal,
        security_score: uint,
        compliance_notes: (string-ascii 50)
    })

(define-map validator_registry
    {validator_address: principal}
    {
        staked_balance: uint,
        total_reviews: uint,
        accuracy_rate: uint,
        last_active_time: uint,
        status: (string-ascii 20)
    })

;; Query functions
(define-read-only (get_domain_info (domain_name (string-ascii 255)))
    (match (map-get? verified_domains {domain_name: domain_name})
        domain_data (ok domain_data)
        (err RECORD_NOT_FOUND_ERROR)))

(define-read-only (is_domain_flagged (domain_name (string-ascii 255)))
    (is-some (map-get? flagged_domains {domain_name: domain_name})))

(define-read-only (get_validator_reputation (validator_address principal))
    (match (map-get? validator_stats {validator_address: validator_address, reviewed_domain: ""})
        validator_data (get reputation_score validator_data)
        u0))

;; Core operations
(define-public (register_verified_domain 
    (domain_name (string-ascii 255))
    (certificate_type (string-ascii 50)))
    (let (
        (current_time (unwrap-panic (get-block-info? time (- block-height u1))))
        (required_stake (* MINIMUM_STAKE_AMOUNT (var-get security_level))))
        
        ;; Input validation
        (asserts! (is-ok (validate-domain-format domain_name)) INVALID_DOMAIN_FORMAT)
        (asserts! (is-ok (validate-cert-type certificate_type)) INVALID_CERT_TYPE)
        (asserts! (is-eq tx-sender (var-get contract_admin)) UNAUTHORIZED_ACCESS)
        (asserts! (>= (stx-get-balance tx-sender) required_stake) INSUFFICIENT_STAKE_ERROR)
        
        (match (map-get? verified_domains {domain_name: domain_name})
            existing_record DUPLICATE_RECORD_ERROR
            (begin
                (try! (stx-transfer? required_stake tx-sender (as-contract tx-sender)))
                (map-set verified_domains
                    {domain_name: domain_name}
                    {
                        domain_owner: tx-sender,
                        verification_status: "verified",
                        created_at: current_time,
                        risk_rating: u0,
                        violation_count: u0,
                        staked_amount: required_stake,
                        last_audit_time: current_time,
                        certificate_type: certificate_type
                    })
                (ok true)))))

(define-public (report_suspicious_domain 
    (domain_name (string-ascii 255)) 
    (evidence (string-ascii 500))
    (risk_score uint))
    (let (
        (current_time (unwrap-panic (get-block-info? time (- block-height u1))))
        (validator_info (default-to 
            {reports_submitted: u0, last_activity_time: u0, reputation_score: u0, staked_funds: u0, successful_reports: u0}
            (map-get? validator_stats {validator_address: tx-sender, reviewed_domain: domain_name}))))
        
        ;; Input validation
        (asserts! (is-ok (validate-domain-format domain_name)) INVALID_DOMAIN_FORMAT)
        (asserts! (is-ok (validate-evidence-format evidence)) INVALID_EVIDENCE_FORMAT)
        (asserts! (is-ok (validate-risk-score risk_score)) INVALID_RISK_SCORE)
        (asserts! (not (var-get system_active)) SYSTEM_LOCKED_ERROR)
        (asserts! (>= (get reputation_score validator_info) REPUTATION_THRESHOLD) INSUFFICIENT_STAKE_ERROR)
        (asserts! (> (- current_time (get last_activity_time validator_info)) COOLDOWN_PERIOD) COOLDOWN_PERIOD_ERROR)
        
        (map-set flagged_domains
            {domain_name: domain_name}
            {
                reporter: tx-sender,
                reported_at: current_time,
                evidence: evidence,
                review_status: "pending",
                risk_score: risk_score,
                affected_users: u1
            })
        
        (map-set validator_stats
            {validator_address: tx-sender, reviewed_domain: domain_name}
            {
                reports_submitted: (+ (get reports_submitted validator_info) u1),
                last_activity_time: current_time,
                reputation_score: (+ (get reputation_score validator_info) u5),
                staked_funds: (get staked_funds validator_info),
                successful_reports: (get successful_reports validator_info)
            })
        (ok true)))

(define-private (update_domain_risk (domain_name (string-ascii 255)) (risk_change int))
    (begin 
        (asserts! (is-ok (validate-domain-format domain_name)) INVALID_DOMAIN_FORMAT)
        (match (map-get? verified_domains {domain_name: domain_name})
            existing_data 
                (begin
                    (map-set verified_domains
                        {domain_name: domain_name}
                        (merge existing_data {
                            risk_rating: (+ (get risk_rating existing_data) 
                                (if (> risk_change 0) 
                                    (to-uint risk_change)
                                    u0))
                        }))
                    (ok true))
            RECORD_NOT_FOUND_ERROR)))

(define-public (confirm_domain_report 
    (domain_name (string-ascii 255))
    (is_confirmed bool))
    (let (
        (current_time (unwrap-panic (get-block-info? time (- block-height u1))))
        (validator_record (unwrap! (map-get? validator_registry {validator_address: tx-sender}) UNAUTHORIZED_ACCESS)))
        
        (asserts! (is-ok (validate-domain-format domain_name)) INVALID_DOMAIN_FORMAT)
        (asserts! (>= (get staked_balance validator_record) MINIMUM_STAKE_AMOUNT) INSUFFICIENT_STAKE_ERROR)
        
        (map-set validator_registry
            {validator_address: tx-sender}
            (merge validator_record {
                total_reviews: (+ (get total_reviews validator_record) u1),
                last_active_time: current_time
            }))
        (if is_confirmed
            (update_domain_risk domain_name 10)
            (update_domain_risk domain_name -5))))

(define-public (join_validator_network (stake_amount uint))
    (let (
        (current_time (unwrap-panic (get-block-info? time (- block-height u1)))))
        (asserts! (>= stake_amount MINIMUM_STAKE_AMOUNT) INSUFFICIENT_STAKE_ERROR)
        (asserts! (>= (stx-get-balance tx-sender) stake_amount) INSUFFICIENT_STAKE_ERROR)
        
        (map-set validator_registry
            {validator_address: tx-sender}
            {
                staked_balance: stake_amount,
                total_reviews: u0,
                accuracy_rate: u100,
                last_active_time: current_time,
                status: "active"
            })
        (unwrap! (stx-transfer? stake_amount tx-sender (as-contract tx-sender))
                 INSUFFICIENT_STAKE_ERROR)
        (ok true)))

;; System management functions
(define-public (update_security_level (new_tier uint))
    (begin
        (asserts! (is-ok (validate-security-tier new_tier)) INVALID_SECURITY_TIER)
        (asserts! (is-eq tx-sender (var-get contract_admin)) UNAUTHORIZED_ACCESS)
        (var-set security_level new_tier)
        (ok true)))

(define-public (set_system_status (active_state bool))
    (begin
        (asserts! (is-eq tx-sender (var-get contract_admin)) UNAUTHORIZED_ACCESS)
        (var-set system_active active_state)
        (ok true)))

(define-public (transfer_admin_rights (new_admin principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract_admin)) UNAUTHORIZED_ACCESS)
        (asserts! (not (is-eq new_admin 'SP000000000000000000002Q6VF78)) INVALID_ADMIN_ADDRESS)
        (var-set contract_admin new_admin)
        (ok true)))

;; System initialization
(define-public (setup_contract (administrator principal))
    (begin
        (asserts! (is-eq tx-sender (var-get contract_admin)) UNAUTHORIZED_ACCESS)
        (asserts! (not (is-eq administrator 'SP000000000000000000002Q6VF78)) INVALID_ADMIN_ADDRESS)
        (var-set contract_admin administrator)
        (var-set security_level u1)
        (var-set system_active false)
        (ok true)))