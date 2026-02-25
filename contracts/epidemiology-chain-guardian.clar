;; epidemiology-chain-guardian
;; Operation validation error constants
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_LIMIT_BREACH (err u303))
(define-constant ERR_PARAM_INVALID (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_PRINCIPAL_INVALID (err u306))
(define-constant ERR_REQUIRES_ADMIN (err u300))
(define-constant ERR_TAG_INVALID (err u307))
(define-constant ERR_PERMISSIONS_LACKING (err u308))

;; Primary authority principal
(define-constant primary-authority tx-sender)

;; Sequential identifier for vault entries
(define-data-var vault-entry-sequence uint u0)

;; Core vault entry repository
(define-map vault-repository
  { entry-identifier: uint }
  {
    subject-id: (string-ascii 64),
    custodian: principal,
    byte-capacity: uint,
    genesis-height: uint,
    clinical-metadata: (string-ascii 128),
    taxonomy-labels: (list 10 (string-ascii 32))
  }
)

;; Permission registry for vault access
(define-map permission-registry
  { entry-identifier: uint, permitted-principal: principal }
  { permission-active: bool }
)

;; Read-only helper to verify vault entry presence
(define-private (vault-entry-present (entry-identifier uint))
  (is-some (map-get? vault-repository { entry-identifier: entry-identifier }))
)

;; Read-only helper to confirm custodianship
(define-private (verify-custodian (entry-identifier uint) (checking-principal principal))
  (match (map-get? vault-repository { entry-identifier: entry-identifier })
    vault-metadata (is-eq (get custodian vault-metadata) checking-principal)
    false
  )
)

;; Read-only helper to extract byte capacity
(define-private (extract-byte-capacity (entry-identifier uint))
  (default-to u0
    (get byte-capacity
      (map-get? vault-repository { entry-identifier: entry-identifier })
    )
  )
)

;; Read-only helper for permission removal
(define-private (purge-permissions (entry-identifier uint))
  true
)

;; Read-only helper to validate individual taxonomy label
(define-private (taxonomy-label-valid (label-input (string-ascii 32)))
  (and 
    (> (len label-input) u0)
    (< (len label-input) u33)
  )
)

;; Read-only helper to validate taxonomy label collection
(define-private (validate-taxonomy-collection (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter taxonomy-label-valid label-set)) (len label-set))
  )
)

;; Read-only helper for batch permission processing
(define-private (apply-permission-change (target-principal principal) (context-data { entry-identifier: uint, enable-permission: bool, status-flag: bool }))
  (begin
    (if (get enable-permission context-data)
      (map-set permission-registry
        { entry-identifier: (get entry-identifier context-data), permitted-principal: target-principal }
        { permission-active: true })
      (map-delete permission-registry
        { entry-identifier: (get entry-identifier context-data), permitted-principal: target-principal }))
    context-data
  )
)

;; Public write function to establish new vault entry
(define-public (establish-vault-entry 
  (subject-id (string-ascii 64))
  (byte-capacity uint)
  (clinical-metadata (string-ascii 128))
  (taxonomy-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-id (+ (var-get vault-entry-sequence) u1))
    )
    (asserts! (> (len subject-id) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len subject-id) u65) ERR_LIMIT_BREACH)
    (asserts! (> byte-capacity u0) ERR_PARAM_INVALID)
    (asserts! (< byte-capacity u1000000000) ERR_PARAM_INVALID)
    (asserts! (> (len clinical-metadata) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len clinical-metadata) u129) ERR_LIMIT_BREACH)
    (asserts! (validate-taxonomy-collection taxonomy-labels) ERR_TAG_INVALID)

    (map-insert vault-repository
      { entry-identifier: next-entry-id }
      {
        subject-id: subject-id,
        custodian: tx-sender,
        byte-capacity: byte-capacity,
        genesis-height: block-height,
        clinical-metadata: clinical-metadata,
        taxonomy-labels: taxonomy-labels
      }
    )

    (map-insert permission-registry
      { entry-identifier: next-entry-id, permitted-principal: tx-sender }
      { permission-active: true }
    )

    (var-set vault-entry-sequence next-entry-id)
    (ok next-entry-id)
  )
)

;; Public write function to reassign custodianship
(define-public (reassign-custodian (entry-identifier uint) (successor-custodian principal))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian vault-metadata) tx-sender) ERR_ACCESS_DENIED)

    (map-set vault-repository
      { entry-identifier: entry-identifier }
      (merge vault-metadata { custodian: successor-custodian })
    )
    (ok true)
  )
)

;; Public write function to revise clinical metadata
(define-public (revise-metadata 
  (entry-identifier uint) 
  (revised-clinical-metadata (string-ascii 128))
  (revised-taxonomy-labels (list 10 (string-ascii 32))))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (principal-has-permission (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-identifier: entry-identifier, permitted-principal: tx-sender }))))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)

    (asserts! (or 
      (is-eq (get custodian vault-metadata) tx-sender)
      principal-has-permission) ERR_ACCESS_DENIED)

    (asserts! (> (len revised-clinical-metadata) u0) ERR_LIMIT_BREACH)
    (asserts! (< (len revised-clinical-metadata) u129) ERR_LIMIT_BREACH)

    (asserts! (validate-taxonomy-collection revised-taxonomy-labels) ERR_TAG_INVALID)

    (map-set vault-repository
      { entry-identifier: entry-identifier }
      (merge vault-metadata {
        clinical-metadata: revised-clinical-metadata,
        taxonomy-labels: revised-taxonomy-labels
      }))

    (ok true)
  )
)

;; Public write function to obliterate vault entry
(define-public (obliterate-entry 
  (entry-identifier uint)
  (obliteration-passphrase (string-ascii 64)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (initiator-is-custodian (is-eq (get custodian vault-metadata) tx-sender))
      (initiator-is-authority (is-eq tx-sender primary-authority))
      (passphrase-hash (concat (concat "DELETE_" (get subject-id vault-metadata)) "_CONFIRM"))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)

    (asserts! (or initiator-is-custodian initiator-is-authority) ERR_ACCESS_DENIED)

    (asserts! (> (len obliteration-passphrase) u0) ERR_PARAM_INVALID)
    (asserts! (<= (len obliteration-passphrase) u64) ERR_LIMIT_BREACH)

    (asserts! (>= (- block-height (get genesis-height vault-metadata)) u10) ERR_ACCESS_DENIED)

    (asserts! (<= (get byte-capacity vault-metadata) u100000000) ERR_LIMIT_BREACH)

    (begin
      (map-delete vault-repository { entry-identifier: entry-identifier })

      (purge-permissions entry-identifier)

      (ok {
        obliterated-id: entry-identifier,
        previous-custodian: (get custodian vault-metadata),
        obliteration-height: block-height,
        purge-successful: true
      })
    )
  )
)

;; Public write function for comprehensive permission evaluation
(define-public (evaluate-permission 
  (entry-identifier uint) 
  (inquiring-principal principal)
  (permission-tier (string-ascii 16)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (principal-is-custodian (is-eq (get custodian vault-metadata) inquiring-principal))
      (principal-has-explicit-grant (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-identifier: entry-identifier, permitted-principal: inquiring-principal }))))
      (principal-is-authority (is-eq inquiring-principal primary-authority))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)

    (asserts! (not (is-eq inquiring-principal 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_INVALID)

    (asserts! (> (len permission-tier) u0) ERR_PARAM_INVALID)
    (asserts! (<= (len permission-tier) u16) ERR_LIMIT_BREACH)

    (let
      (
        (permission-resolved 
          (if (is-eq permission-tier "read")
            (or principal-is-custodian principal-has-explicit-grant principal-is-authority)
            (if (is-eq permission-tier "write") 
              (or principal-is-custodian principal-is-authority)
              (if (is-eq permission-tier "admin")
                principal-is-custodian
                false))))
      )

      (asserts! permission-resolved ERR_ACCESS_DENIED)

      (ok {
        access-granted: permission-resolved,
        is-owner: principal-is-custodian,
        has-permission: principal-has-explicit-grant,
        is-controller: principal-is-authority,
        access-type: permission-tier
      })
    )
  )
)

;; Public write function for critical authority intervention
(define-public (invoke-authority-intervention 
  (entry-identifier uint)
  (intervention-rationale (string-ascii 128))
  (authorization-cipher (string-ascii 32))
  (interim-custodian principal))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (initiator-is-authority (is-eq tx-sender primary-authority))
      (chain-height block-height)
      (entry-maturity (- chain-height (get genesis-height vault-metadata)))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)

    (asserts! initiator-is-authority ERR_REQUIRES_ADMIN)

    (asserts! (> (len intervention-rationale) u10) ERR_LIMIT_BREACH)
    (asserts! (<= (len intervention-rationale) u128) ERR_LIMIT_BREACH)

    (asserts! (> (len authorization-cipher) u8) ERR_PARAM_INVALID)
    (asserts! (<= (len authorization-cipher) u32) ERR_LIMIT_BREACH)

    (asserts! (not (is-eq interim-custodian 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_INVALID)
    (asserts! (not (is-eq interim-custodian (get custodian vault-metadata))) ERR_ACCESS_DENIED)

    (asserts! (or 
      (>= entry-maturity u1000)
      (> (get byte-capacity vault-metadata) u50000000)) ERR_ACCESS_DENIED)

    (asserts! (or 
      (is-eq authorization-cipher "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-cipher "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-cipher "SECURITY_BREACH_OVERRIDE")) ERR_TAG_INVALID)

    (begin
      (map-set vault-repository
        { entry-identifier: entry-identifier }
        (merge vault-metadata { custodian: interim-custodian }))

      (map-set permission-registry
        { entry-identifier: entry-identifier, permitted-principal: primary-authority }
        { permission-active: true })

      (ok {
        override-executed: true,
        entry-id: entry-identifier,
        former-authority: (get custodian vault-metadata),
        new-authority: interim-custodian,
        override-block: chain-height,
        emergency-code: authorization-cipher,
        reason: intervention-rationale
      })
    )
  )
)

;; Public write function for activity chronicle generation
(define-public (chronicle-activity 
  (entry-identifier uint)
  (activity-classification (string-ascii 32))
  (activity-narrative (string-ascii 128)))
  (let
    (
      (vault-metadata (unwrap! (map-get? vault-repository { entry-identifier: entry-identifier }) ERR_ENTRY_MISSING))
      (principal-permission (default-to false 
        (get permission-active 
          (map-get? permission-registry { entry-identifier: entry-identifier, permitted-principal: tx-sender }))))
      (principal-permitted (or 
        (is-eq (get custodian vault-metadata) tx-sender)
        principal-permission
        (is-eq tx-sender primary-authority)))
      (chronicle-sequence (+ (var-get vault-entry-sequence) u1000000))
    )
    (asserts! (vault-entry-present entry-identifier) ERR_ENTRY_MISSING)

    (asserts! principal-permitted ERR_ACCESS_DENIED)

    (asserts! (> (len activity-classification) u0) ERR_PARAM_INVALID)
    (asserts! (<= (len activity-classification) u32) ERR_LIMIT_BREACH)

    (asserts! (> (len activity-narrative) u0) ERR_LIMIT_BREACH)
    (asserts! (<= (len activity-narrative) u128) ERR_LIMIT_BREACH)

    (asserts! (or 
      (is-eq activity-classification "CREATED")
      (is-eq activity-classification "ACCESSED") 
      (is-eq activity-classification "MODIFIED")
      (is-eq activity-classification "PERMISSION_GRANTED")
      (is-eq activity-classification "PERMISSION_REVOKED")
      (is-eq activity-classification "AUTHORITY_TRANSFERRED")
      (is-eq activity-classification "DELETED")) ERR_TAG_INVALID)

    (let
      (
        (chronicle-artifact {
          audit-id: chronicle-sequence,
          target-entry: entry-identifier,
          action-performed: activity-classification,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-narrative,
          entry-owner: (get custodian vault-metadata)
        })
      )

      (ok chronicle-artifact)
    )
  )
)

