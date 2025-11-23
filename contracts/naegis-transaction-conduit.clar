;; Naegis-Transaction-Conduit
;; Decentralized registry management system

(define-constant FAULT_RECORD_MISSING (err u301))
(define-constant FAULT_RECORD_DUPLICATE (err u302))
(define-constant FAULT_LABEL_MALFORMED (err u303))
(define-constant FAULT_METRIC_OUTOFRANGE (err u304))
(define-constant FAULT_UNAUTHORIZED_ACTION (err u305))
(define-constant FAULT_COORDINATES_INVALID (err u306))
(define-constant FAULT_PROCESS_HALTED (err u307))
(define-constant FAULT_PERMISSION_VOID (err u308))
(define-constant FAULT_VALIDATION_ERROR (err u309))
(define-constant FAULT_PRINCIPAL_MALFORMED (err u310))
(define-constant FAULT_MONITOR_DUPLICATE (err u311))
(define-constant FAULT_MONITOR_MISSING (err u312))

;; Primary authority principal
(define-constant PROTOCOL_OVERSEER tx-sender)

;; Incremental record identifier
(define-data-var registry-sequence uint u0)

;; Permission grant tracking map
(define-map authorization-registry
  { record-id: uint, authorized-principal: principal }
  { 
    permission-status: bool,
    issuer-principal: principal,
    grant-height: uint
  }
)

;; Monitoring subscription tracking map
(define-map surveillance-registry
  { watcher-principal: principal, monitored-record: uint }
  {
    monitoring-inception: uint,
    last-ping-height: uint
  }
)

;; Primary record storage map
(define-map record-repository
  { record-id: uint }
  {
    record-label: (string-ascii 64),
    custodian-principal: principal,
    magnitude-metric: uint,
    inception-height: uint,
    spatial-coordinates: (string-ascii 32),
    record-descriptor: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Custodian transfer function
(define-public (transfer-custodianship (identifier uint) (new-custodian principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (custodian-match-check identifier tx-sender) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-custodian tx-sender)) FAULT_VALIDATION_ERROR)
    (asserts! (principal-validity-check new-custodian) FAULT_PRINCIPAL_MALFORMED)

    (map-set record-repository
      { record-id: identifier }
      (merge record-data { custodian-principal: new-custodian })
    )
    (map-set authorization-registry
      { record-id: identifier, authorized-principal: new-custodian }
      {
        permission-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Authorization grant function
(define-public (grant-authorization (identifier uint) (recipient principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (custodian-match-check identifier tx-sender) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient tx-sender)) FAULT_VALIDATION_ERROR)

    (map-set authorization-registry
      { record-id: identifier, authorized-principal: recipient }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Authorization revocation function
(define-public (revoke-authorization (identifier uint) (target principal))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { record-id: identifier, authorized-principal: target }) FAULT_UNAUTHORIZED_ACTION))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (custodian-match-check identifier tx-sender) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target tx-sender)) FAULT_VALIDATION_ERROR)

    (map-delete authorization-registry { record-id: identifier, authorized-principal: target })
    (if (surveillance-active-check identifier target)
      (map-delete surveillance-registry { watcher-principal: target, monitored-record: identifier })
      true
    )
    (ok true)
  )
)

;; Surveillance subscription activation
(define-public (initiate-surveillance (identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (authorization-check identifier tx-sender) FAULT_PERMISSION_VOID)
    (asserts! (not (surveillance-active-check identifier tx-sender)) FAULT_MONITOR_DUPLICATE)

    (map-insert surveillance-registry
      { watcher-principal: tx-sender, monitored-record: identifier }
      {
        monitoring-inception: block-height,
        last-ping-height: block-height
      }
    )
    (ok true)
  )
)

;; Record integrity validation function
(define-public (validate-record-integrity (identifier uint))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
      (custodian-auth (map-get? authorization-registry { record-id: identifier, authorized-principal: (get custodian-principal record-data) }))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (custodian-match-check identifier tx-sender) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (is-some custodian-auth) FAULT_PERMISSION_VOID)
    (asserts! (and (> (len (get record-label record-data)) u0) (< (len (get record-label record-data)) u65)) FAULT_LABEL_MALFORMED)
    (asserts! (and (> (get magnitude-metric record-data) u0) (< (get magnitude-metric record-data) u1000000000)) FAULT_METRIC_OUTOFRANGE)
    (asserts! (and (> (len (get spatial-coordinates record-data)) u0) (< (len (get spatial-coordinates record-data)) u33)) FAULT_COORDINATES_INVALID)
    (asserts! (and (> (len (get record-descriptor record-data)) u0) (< (len (get record-descriptor record-data)) u129)) FAULT_LABEL_MALFORMED)
    (asserts! (validate-marker-array (get classification-markers record-data)) FAULT_LABEL_MALFORMED)
    (ok true)
  )
)


;; Classification marker validation helper
(define-private (validate-marker-syntax (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Classification markers collection validator
(define-private (validate-marker-array (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter validate-marker-syntax markers)) (len markers))
  )
)

;; Record existence verification
(define-private (record-exists-check (identifier uint))
  (is-some (map-get? record-repository { record-id: identifier }))
)

;; Custodian authority verification
(define-private (custodian-match-check (identifier uint) (principal-addr principal))
  (match (map-get? record-repository { record-id: identifier })
    record-data (is-eq (get custodian-principal record-data) principal-addr)
    false
  )
)

;; Principal address validity check
(define-private (principal-validity-check (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Authorization status verification
(define-private (authorization-check (identifier uint) (principal-addr principal))
  (match (map-get? authorization-registry { record-id: identifier, authorized-principal: principal-addr })
    auth-data (get permission-status auth-data)
    false
  )
)

;; Surveillance subscription status check
(define-private (surveillance-active-check (identifier uint) (principal-addr principal))
  (is-some (map-get? surveillance-registry { watcher-principal: principal-addr, monitored-record: identifier }))
)

;; Public authorization status query
(define-read-only (query-authorization-status (identifier uint) (principal-addr principal))
  (ok (authorization-check identifier principal-addr))
)

;; Record registration function
(define-public (register-new-record (label (string-ascii 64)) (metric uint) (coordinates (string-ascii 32)) 
                                  (descriptor (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (next-identifier (+ (var-get registry-sequence) u1))
    )
    (asserts! (> (len label) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len label) u65) FAULT_LABEL_MALFORMED)
    (asserts! (> metric u0) FAULT_METRIC_OUTOFRANGE)
    (asserts! (< metric u1000000000) FAULT_METRIC_OUTOFRANGE)
    (asserts! (> (len coordinates) u0) FAULT_COORDINATES_INVALID)
    (asserts! (< (len coordinates) u33) FAULT_COORDINATES_INVALID)
    (asserts! (> (len descriptor) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len descriptor) u129) FAULT_LABEL_MALFORMED)
    (asserts! (validate-marker-array markers) FAULT_LABEL_MALFORMED)

    (map-insert record-repository
      { record-id: next-identifier }
      {
        record-label: label,
        custodian-principal: tx-sender,
        magnitude-metric: metric,
        inception-height: block-height,
        spatial-coordinates: coordinates,
        record-descriptor: descriptor,
        classification-markers: markers
      }
    )
    (map-insert authorization-registry
      { record-id: next-identifier, authorized-principal: tx-sender }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (var-set registry-sequence next-identifier)
    (ok next-identifier)
  )
)

;; Record modification function
(define-public (update-record-attributes (identifier uint) (new-label (string-ascii 64)) (new-metric uint) 
                                 (new-coordinates (string-ascii 32)) (new-descriptor (string-ascii 128)) 
                                 (new-markers (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len new-label) u65) FAULT_LABEL_MALFORMED)
    (asserts! (> new-metric u0) FAULT_METRIC_OUTOFRANGE)
    (asserts! (< new-metric u1000000000) FAULT_METRIC_OUTOFRANGE)
    (asserts! (> (len new-coordinates) u0) FAULT_COORDINATES_INVALID)
    (asserts! (< (len new-coordinates) u33) FAULT_COORDINATES_INVALID)
    (asserts! (> (len new-descriptor) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len new-descriptor) u129) FAULT_LABEL_MALFORMED)
    (asserts! (validate-marker-array new-markers) FAULT_LABEL_MALFORMED)

    (map-set record-repository
      { record-id: identifier }
      (merge record-data { 
        record-label: new-label, 
        magnitude-metric: new-metric, 
        spatial-coordinates: new-coordinates, 
        record-descriptor: new-descriptor, 
        classification-markers: new-markers 
      })
    )
    (ok true)
  )
)

;; Challenge-response protocol execution
(define-public (execute-challenge-protocol (identifier uint) (challenge-value uint) (operation-marker (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
      (auth-data (unwrap! (map-get? authorization-registry { record-id: identifier, authorized-principal: tx-sender }) FAULT_PERMISSION_VOID))
      (computed-response (+ identifier block-height (get magnitude-metric record-data)))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (authorization-check identifier tx-sender) FAULT_PERMISSION_VOID)
    (asserts! (> (len operation-marker) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len operation-marker) u33) FAULT_LABEL_MALFORMED)
    (asserts! (> challenge-value u0) FAULT_VALIDATION_ERROR)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) FAULT_VALIDATION_ERROR)

    (map-set authorization-registry
      { record-id: identifier, authorized-principal: tx-sender }
      (merge auth-data { grant-height: block-height })
    )
    (ok computed-response)
  )
)

;; Activity logging function
(define-public (log-activity-event (identifier uint) (event-classification (string-ascii 32)) (event-metadata (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (authorization-check identifier tx-sender) FAULT_PERMISSION_VOID)
    (asserts! (> (len event-classification) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len event-classification) u33) FAULT_LABEL_MALFORMED)
    (asserts! (> (len event-metadata) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len event-metadata) u97) FAULT_LABEL_MALFORMED)

    (map-set authorization-registry
      { record-id: identifier, authorized-principal: tx-sender }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative override function
(define-public (override-custodian-assignment (identifier uint) (override-custodian principal) (override-reasoning (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? record-repository { record-id: identifier }) FAULT_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OVERSEER) FAULT_UNAUTHORIZED_ACTION)
    (asserts! (record-exists-check identifier) FAULT_RECORD_MISSING)
    (asserts! (principal-validity-check override-custodian) FAULT_PRINCIPAL_MALFORMED)
    (asserts! (> (len override-reasoning) u0) FAULT_LABEL_MALFORMED)
    (asserts! (< (len override-reasoning) u65) FAULT_LABEL_MALFORMED)
    (asserts! (not (is-eq override-custodian (get custodian-principal record-data))) FAULT_VALIDATION_ERROR)

    (map-set record-repository
      { record-id: identifier }
      (merge record-data { custodian-principal: override-custodian })
    )
    (map-set authorization-registry
      { record-id: identifier, authorized-principal: override-custodian }
      {
        permission-status: true,
        issuer-principal: PROTOCOL_OVERSEER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

