;; arkive-possession-network

;; Error code constants
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_MASS_INVALID (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_COORDINATES_INVALID (err u406))
(define-constant ERR_UNAVAILABLE (err u407))
(define-constant ERR_FORBIDDEN (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_MONITOR_EXISTS (err u411))
(define-constant ERR_MONITOR_MISSING (err u412))

;; Contract administrator principal
(define-constant CONTRACT_OWNER tx-sender)

;; Global counter for total items
(define-data-var item-counter uint u0)

;; Storage map for item metadata
(define-map item-metadata
  { item-identifier: uint }
  {
    label-text: (string-ascii 64),
    owner-principal: principal,
    mass-value: uint,
    registration-height: uint,
    coordinates-text: (string-ascii 32),
    description-text: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Permission tracking map
(define-map permission-grants
  { item-identifier: uint, permitted-principal: principal }
  { 
    permission-active: bool,
    grantor-principal: principal,
    grant-height: uint
  }
)

;; User monitoring map
(define-map monitoring-registry
  { monitor-principal: principal, item-identifier: uint }
  {
    registration-height: uint,
    last-update-height: uint
  }
)

;; Public function to delete item entry
(define-public (delete-item-entry (item-identifier uint))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal metadata-record) tx-sender) ERR_PERMISSION_DENIED)

    (map-delete item-metadata { item-identifier: item-identifier })
    (ok true)
  )
)

;; Public function to transfer ownership
(define-public (ownership-transfer (item-identifier uint) (recipient-principal principal))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (principal-validation recipient-principal) ERR_PRINCIPAL_INVALID)

    (map-set item-metadata
      { item-identifier: item-identifier }
      (merge metadata-record { owner-principal: recipient-principal })
    )

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: recipient-principal }
      {
        permission-active: true,
        grantor-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function for administrative ownership override
(define-public (administrative-ownership-override 
  (item-identifier uint) 
  (new-owner-principal principal) 
  (justification-text (string-ascii 64)))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_PERMISSION_DENIED)
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (principal-validation new-owner-principal) ERR_PRINCIPAL_INVALID)
    (asserts! (and (> (len justification-text) u0) (< (len justification-text) u65)) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-owner-principal (get owner-principal metadata-record))) ERR_VERIFICATION_FAILED)

    (map-set item-metadata
      { item-identifier: item-identifier }
      (merge metadata-record { owner-principal: new-owner-principal })
    )

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: new-owner-principal }
      {
        permission-active: true,
        grantor-principal: CONTRACT_OWNER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to grant permission
(define-public (permission-grant (item-identifier uint) (recipient-principal principal))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: recipient-principal }
      { 
        permission-active: true,
        grantor-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke permission
(define-public (permission-revocation (item-identifier uint) (target-principal principal))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
      (permission-record (unwrap! (map-get? permission-grants { item-identifier: item-identifier, permitted-principal: target-principal }) ERR_PERMISSION_DENIED))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-grants { item-identifier: item-identifier, permitted-principal: target-principal })

    (if (monitoring-status-check item-identifier target-principal)
      (map-delete monitoring-registry { monitor-principal: target-principal, item-identifier: item-identifier })
      true
    )
    (ok true)
  )
)

;; Public function to reset all permissions
(define-public (permission-reset (item-identifier uint))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-identifier tx-sender) ERR_PERMISSION_DENIED)

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: tx-sender }
      { 
        permission-active: true,
        grantor-principal: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to add item to monitoring list
(define-public (monitoring-list-addition (item-identifier uint))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (not (monitoring-status-check item-identifier tx-sender)) ERR_MONITOR_EXISTS)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, item-identifier: item-identifier }
      {
        registration-height: block-height,
        last-update-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove item from monitoring list
(define-public (monitoring-list-removal (item-identifier uint))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (monitoring-status-check item-identifier tx-sender) ERR_MONITOR_MISSING)

    (map-delete monitoring-registry { monitor-principal: tx-sender, item-identifier: item-identifier })
    (ok true)
  )
)

;; Public function to execute authentication verification
(define-public (authentication-verification-execution 
  (item-identifier uint) 
  (verification-value uint) 
  (operation-label (string-ascii 32)))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
      (permission-record (unwrap! (map-get? permission-grants { item-identifier: item-identifier, permitted-principal: tx-sender }) ERR_FORBIDDEN))
      (computed-hash (+ item-identifier block-height (get mass-value metadata-record)))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (and (> (len operation-label) u0) (< (len operation-label) u33)) ERR_LABEL_INVALID)
    (asserts! (> verification-value u0) ERR_VERIFICATION_FAILED)
    (asserts! (is-eq (mod computed-hash u1000) (mod verification-value u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: tx-sender }
      (merge permission-record { grant-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Public function to record activity log
(define-public (activity-log-recording 
  (item-identifier uint) 
  (log-category (string-ascii 32)) 
  (log-content (string-ascii 96)))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-identifier tx-sender) ERR_FORBIDDEN)
    (asserts! (and (> (len log-category) u0) (< (len log-category) u33)) ERR_LABEL_INVALID)
    (asserts! (and (> (len log-content) u0) (< (len log-content) u97)) ERR_LABEL_INVALID)

    (map-set permission-grants
      { item-identifier: item-identifier, permitted-principal: tx-sender }
      { 
        permission-active: true,
        grantor-principal: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function to validate item integrity
(define-public (item-integrity-validation (item-identifier uint))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
      (owner-permission (map-get? permission-grants { item-identifier: item-identifier, permitted-principal: (get owner-principal metadata-record) }))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (is-some owner-permission) ERR_FORBIDDEN)
    (asserts! (and (> (len (get label-text metadata-record)) u0) (< (len (get label-text metadata-record)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-value metadata-record) u0) (< (get mass-value metadata-record) u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len (get coordinates-text metadata-record)) u0) (< (len (get coordinates-text metadata-record)) u33)) ERR_COORDINATES_INVALID)
    (asserts! (and (> (len (get description-text metadata-record)) u0) (< (len (get description-text metadata-record)) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-list-validation (get metadata-tags metadata-record)) ERR_LABEL_INVALID)

    (ok true)
  )
)


;; Private function to verify item existence
(define-private (item-exists-check (item-identifier uint))
  (is-some (map-get? item-metadata { item-identifier: item-identifier }))
)

;; Private function to confirm ownership
(define-private (ownership-verification (item-identifier uint) (principal-to-check principal))
  (match (map-get? item-metadata { item-identifier: item-identifier })
    metadata-record (is-eq (get owner-principal metadata-record) principal-to-check)
    false
  )
)

;; Private function to validate principal address
(define-private (principal-validation (principal-address principal))
  (not (is-eq principal-address 'ST000000000000000000002AMW42H))
)

;; Private function to check permission status
(define-private (permission-status-check (item-identifier uint) (principal-to-check principal))
  (match (map-get? permission-grants { item-identifier: item-identifier, permitted-principal: principal-to-check })
    permission-record (get permission-active permission-record)
    false
  )
)

;; Private function to check monitoring status
(define-private (monitoring-status-check (item-identifier uint) (principal-to-check principal))
  (is-some (map-get? monitoring-registry { monitor-principal: principal-to-check, item-identifier: item-identifier }))
)

;; Private function to retrieve mass value
(define-private (mass-value-retrieval (item-identifier uint))
  (default-to u0 
    (get mass-value 
      (map-get? item-metadata { item-identifier: item-identifier })
    )
  )
)

;; Private function to validate individual tag
(define-private (single-tag-validation (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Private function to validate tag list
(define-private (tag-list-validation (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter single-tag-validation tag-collection)) (len tag-collection))
  )
)

;; Public function to create new item entry
(define-public (create-item-entry 
  (label (string-ascii 64)) 
  (mass uint) 
  (coordinates (string-ascii 32)) 
  (description (string-ascii 128)) 
  (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-identifier (+ (var-get item-counter) u1))
    )
    (asserts! (and (> (len label) u0) (< (len label) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> mass u0) (< mass u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len coordinates) u0) (< (len coordinates) u33)) ERR_COORDINATES_INVALID)
    (asserts! (and (> (len description) u0) (< (len description) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-list-validation tags) ERR_LABEL_INVALID)

    (map-insert item-metadata
      { item-identifier: new-identifier }
      {
        label-text: label,
        owner-principal: tx-sender,
        mass-value: mass,
        registration-height: block-height,
        coordinates-text: coordinates,
        description-text: description,
        metadata-tags: tags
      }
    )

    (map-insert permission-grants
      { item-identifier: new-identifier, permitted-principal: tx-sender }
      { 
        permission-active: true,
        grantor-principal: tx-sender,
        grant-height: block-height
      }
    )

    (var-set item-counter new-identifier)
    (ok new-identifier)
  )
)

;; Public function to update item metadata
(define-public (update-item-metadata 
  (item-identifier uint) 
  (updated-label (string-ascii 64)) 
  (updated-mass uint) 
  (updated-coordinates (string-ascii 32)) 
  (updated-description (string-ascii 128)) 
  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (metadata-record (unwrap! (map-get? item-metadata { item-identifier: item-identifier }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-identifier) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal metadata-record) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len updated-label) u0) (< (len updated-label) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> updated-mass u0) (< updated-mass u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len updated-coordinates) u0) (< (len updated-coordinates) u33)) ERR_COORDINATES_INVALID)
    (asserts! (and (> (len updated-description) u0) (< (len updated-description) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-list-validation updated-tags) ERR_LABEL_INVALID)

    (map-set item-metadata
      { item-identifier: item-identifier }
      (merge metadata-record { 
        label-text: updated-label, 
        mass-value: updated-mass, 
        coordinates-text: updated-coordinates, 
        description-text: updated-description, 
        metadata-tags: updated-tags 
      })
    )
    (ok true)
  )
)




