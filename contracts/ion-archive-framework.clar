;; ion-archive-framework

(define-constant ERR_ITEM_ABSENT (err u301))
(define-constant ERR_ITEM_EXISTS (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_METRIC_INVALID (err u304))
(define-constant ERR_CUSTODIAN_INVALID (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_OPERATION_FORBIDDEN (err u307))
(define-constant ERR_VIEW_BLOCKED (err u308))
(define-constant ERR_TOKEN_MALFORMED (err u309))
(define-constant ERR_ADDRESS_CORRUPTED (err u310))
(define-constant ERR_CATALOG_DUPLICATE (err u311))
(define-constant ERR_CATALOG_ABSENT (err u312))

(define-constant PRIMARY_AUTHORITY tx-sender)

(define-data-var registry-count uint u0)

(define-map catalog-preferences
  { owner-address: principal, entry-target: uint }
  {
    timestamp-added: uint,
    timestamp-updated: uint
  }
)


(define-map archive-entries
  { entry-index: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    metric-value: uint,
    block-recorded: uint,
    zone-identifier: (string-ascii 32),
    annotation-text: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

(define-map access-permissions
  { entry-index: uint, accessor-address: principal }
  { 
    access-enabled: bool,
    grantor-address: principal,
    timestamp-granted: uint
  }
)

(define-private (entry-exists? (entry-index uint))
  (is-some (map-get? archive-entries { entry-index: entry-index }))
)

(define-private (in-catalog? (entry-index uint) (owner-address principal))
  (is-some (map-get? catalog-preferences { owner-address: owner-address, entry-target: entry-index }))
)

(define-private (is-custodian? (entry-index uint) (check-address principal))
  (match (map-get? archive-entries { entry-index: entry-index })
    entry-data (is-eq (get custodian-address entry-data) check-address)
    false
  )
)

(define-private (marker-valid? (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

(define-private (markers-valid? (marker-collection (list 10 (string-ascii 32))))
  (and
    (> (len marker-collection) u0)
    (<= (len marker-collection) u10)
    (is-eq (len (filter marker-valid? marker-collection)) (len marker-collection))
  )
)

(define-private (address-valid? (check-address principal))
  (not (is-eq check-address 'ST000000000000000000002AMW42H))
)

(define-private (has-access? (entry-index uint) (accessor-address principal))
  (match (map-get? access-permissions { entry-index: entry-index, accessor-address: accessor-address })
    permission-data (get access-enabled permission-data)
    false
  )
)


(define-public (authenticate-operation (entry-index uint) (auth-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
      (permission-data (unwrap! (map-get? access-permissions { entry-index: entry-index, accessor-address: tx-sender }) ERR_VIEW_BLOCKED))
      (hash-result (+ entry-index block-height (get metric-value entry-data)))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (has-access? entry-index tx-sender) ERR_VIEW_BLOCKED)
    (asserts! (> (len operation-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-label) u33) ERR_LABEL_INVALID)
    (asserts! (> auth-value u0) ERR_TOKEN_MALFORMED)

    (asserts! (is-eq (mod hash-result u1000) (mod auth-value u1000)) ERR_TOKEN_MALFORMED)

    (map-set access-permissions
      { entry-index: entry-index, accessor-address: tx-sender }
      (merge permission-data { timestamp-granted: block-height })
    )

    (ok hash-result)
  )
)

(define-public (log-interaction (entry-index uint) (interaction-label (string-ascii 32)) (interaction-details (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (has-access? entry-index tx-sender) ERR_VIEW_BLOCKED)
    (asserts! (> (len interaction-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len interaction-label) u33) ERR_LABEL_INVALID)
    (asserts! (> (len interaction-details) u0) ERR_LABEL_INVALID)
    (asserts! (< (len interaction-details) u97) ERR_LABEL_INVALID)

    (map-set access-permissions
      { entry-index: entry-index, accessor-address: tx-sender }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        timestamp-granted: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (register-entry (label (string-ascii 64)) (metric uint) (zone (string-ascii 32)) 
                                    (annotation (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (new-index (+ (var-get registry-count) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> metric u0) ERR_METRIC_INVALID)
    (asserts! (< metric u1000000000) ERR_METRIC_INVALID)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len annotation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len annotation) u129) ERR_LABEL_INVALID)
    (asserts! (markers-valid? markers) ERR_LABEL_INVALID)

    (map-insert archive-entries
      { entry-index: new-index }
      {
        entry-label: label,
        custodian-address: tx-sender,
        metric-value: metric,
        block-recorded: block-height,
        zone-identifier: zone,
        annotation-text: annotation,
        classification-markers: markers
      }
    )

    (map-insert access-permissions
      { entry-index: new-index, accessor-address: tx-sender }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        timestamp-granted: block-height
      }
    )
    (var-set registry-count new-index)
    (ok new-index)
  )
)

(define-public (update-entry (entry-index uint) (label (string-ascii 64)) (metric uint) 
                                    (zone (string-ascii 32)) (annotation (string-ascii 128)) 
                                    (markers (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_CUSTODIAN_INVALID)
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> metric u0) ERR_METRIC_INVALID)
    (asserts! (< metric u1000000000) ERR_METRIC_INVALID)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len annotation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len annotation) u129) ERR_LABEL_INVALID)
    (asserts! (markers-valid? markers) ERR_LABEL_INVALID)

    (map-set archive-entries
      { entry-index: entry-index }
      (merge entry-data { 
        entry-label: label, 
        metric-value: metric, 
        zone-identifier: zone, 
        annotation-text: annotation, 
        classification-markers: markers 
      })
    )
    (ok true)
  )
)

(define-public (transfer-custody (entry-index uint) (new-custodian principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (is-custodian? entry-index tx-sender) ERR_CUSTODIAN_INVALID)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_TOKEN_MALFORMED)
    (asserts! (address-valid? new-custodian) ERR_ADDRESS_CORRUPTED)

    (map-set archive-entries
      { entry-index: entry-index }
      (merge entry-data { custodian-address: new-custodian })
    )

    (map-set access-permissions
      { entry-index: entry-index, accessor-address: new-custodian }
      {
        access-enabled: true,
        grantor-address: tx-sender,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

(define-public (admin-custody-override (entry-index uint) (new-custodian principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (is-eq tx-sender PRIMARY_AUTHORITY) ERR_CUSTODIAN_INVALID)
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (address-valid? new-custodian) ERR_ADDRESS_CORRUPTED)
    (asserts! (> (len reason) u0) ERR_LABEL_INVALID)
    (asserts! (< (len reason) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-custodian (get custodian-address entry-data))) ERR_TOKEN_MALFORMED)

    (map-set archive-entries
      { entry-index: entry-index }
      (merge entry-data { custodian-address: new-custodian })
    )

    (map-set access-permissions
      { entry-index: entry-index, accessor-address: new-custodian }
      {
        access-enabled: true,
        grantor-address: PRIMARY_AUTHORITY,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

(define-public (grant-access (entry-index uint) (accessor-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (is-custodian? entry-index tx-sender) ERR_CUSTODIAN_INVALID)
    (asserts! (not (is-eq accessor-address tx-sender)) ERR_TOKEN_MALFORMED)

    (map-set access-permissions
      { entry-index: entry-index, accessor-address: accessor-address }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        timestamp-granted: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (entry-index uint) (accessor-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
      (permission-data (unwrap! (map-get? access-permissions { entry-index: entry-index, accessor-address: accessor-address }) ERR_CUSTODIAN_INVALID))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (is-custodian? entry-index tx-sender) ERR_CUSTODIAN_INVALID)
    (asserts! (not (is-eq accessor-address tx-sender)) ERR_TOKEN_MALFORMED)

    (map-delete access-permissions { entry-index: entry-index, accessor-address: accessor-address })
    (if (in-catalog? entry-index accessor-address)
      (map-delete catalog-preferences { owner-address: accessor-address, entry-target: entry-index })
      true
    )
    (ok true)
  )
)

(define-public (add-to-catalog (entry-index uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (has-access? entry-index tx-sender) ERR_VIEW_BLOCKED)
    (asserts! (not (in-catalog? entry-index tx-sender)) ERR_CATALOG_DUPLICATE)

    (map-insert catalog-preferences
      { owner-address: tx-sender, entry-target: entry-index }
      {
        timestamp-added: block-height,
        timestamp-updated: block-height
      }
    )
    (ok true)
  )
)

(define-public (validate-integrity (entry-index uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-index: entry-index }) ERR_ITEM_ABSENT))
      (custodian-permission (map-get? access-permissions { entry-index: entry-index, accessor-address: (get custodian-address entry-data) }))
    )
    (asserts! (entry-exists? entry-index) ERR_ITEM_ABSENT)
    (asserts! (is-custodian? entry-index tx-sender) ERR_CUSTODIAN_INVALID)

    (asserts! (is-some custodian-permission) ERR_VIEW_BLOCKED)
    (asserts! (and (> (len (get entry-label entry-data)) u0) (< (len (get entry-label entry-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get metric-value entry-data) u0) (< (get metric-value entry-data) u1000000000)) ERR_METRIC_INVALID)
    (asserts! (and (> (len (get zone-identifier entry-data)) u0) (< (len (get zone-identifier entry-data)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get annotation-text entry-data)) u0) (< (len (get annotation-text entry-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (markers-valid? (get classification-markers entry-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)


