;;;; Deterministic NHI authorization and hash-chained audit core.
;;;; All monetary values are integer USDC microunits. No network or signing lives here.
(defpackage #:nhi-policy
  (:use #:cl)
  (:export #:canonical #:sha256-hex #:initial-state #:state-p #:copy-state
           #:state-spent #:state-confirmed #:state-nonces #:state-halted
           #:state-halt-reason #:state-sequence #:state-previous-hash
           #:state-signatures #:decide #:record-decision #:record-halt
           #:record-observation #:replay #:read-log #:read-policy-file
           #:append-log-event #:authorize-file #:halt-file #:observe-file
           #:verify-audit-file #:state-to-alist))
(in-package #:nhi-policy)

(defconstant +absolute-usdc-cap+ 1000000
  "One USDC in integer microunits; a policy may only lower this ceiling.")
(defconstant +zero-hash+ "0000000000000000000000000000000000000000000000000000000000000000")
(defparameter +intent-keys+
  '(:version :delegator :subject :action :cluster :rpc-id :recipient :mint
    :amount :nonce :issued-at :not-after))
(defparameter +policy-keys+
  '(:version :delegator :subject :action :cluster :rpc-ids :mint :recipients
    :max-per-transaction :total-budget :max-ttl))
(defparameter +event-keys+ '(:sequence :previous-hash :kind :at :payload :hash))

(defstruct state
  (spent 0)
  (confirmed 0)
  (nonces nil)
  (halted nil)
  (halt-reason nil)
  (sequence 0)
  (previous-hash +zero-hash+)
  (signatures nil))

(defun initial-state () (make-state))

(defun state-to-alist (s)
  (list (cons :spent (state-spent s))
        (cons :confirmed (state-confirmed s))
        (cons :nonces (state-nonces s))
        (cons :halted (if (state-halted s) t nil))
        (cons :halt-reason (state-halt-reason s))
        (cons :sequence (state-sequence s))
        (cons :previous-hash (state-previous-hash s))
        (cons :signatures (state-signatures s))))

(defun canonical (value)
  "Canonical, length-unambiguous S-expression bytes for authorized data types."
  (labels ((emit (v)
             (cond
               ((null v) "nil")
               ((eq v t) "t")
               ((integerp v) (write-to-string v :base 10 :radix nil :readably nil))
               ((keywordp v)
                (concatenate 'string ":" (string-downcase (symbol-name v))))
               ((stringp v)
                (with-standard-io-syntax
                  (let ((*print-readably* t) (*print-escape* t)
                        (*print-case* :upcase) (*print-circle* nil)
                        (text (make-string (length v) :element-type 'character)))
                    (replace text v)
                    (write-to-string text :readably t :escape t))))
               ((consp v)
                (with-output-to-string (out)
                  (write-char #\( out)
                  (loop for tail = v then (cdr tail)
                        for first = t then nil
                        while (consp tail)
                        do (unless first (write-char #\Space out))
                           (write-string (emit (car tail)) out)
                        finally
                           (unless (null tail)
                             (write-string " . " out)
                             (write-string (emit tail) out)))
                  (write-char #\) out)))
               (t (error "Non-canonical data type: ~s" (type-of v))))))
    (emit value)))

(defun sha256-hex (text)
  (let ((digest (ironclad:digest-sequence
                 :sha256 (sb-ext:string-to-octets text :external-format :utf-8))))
    (ironclad:byte-array-to-hex-string digest)))

(defun alist-shape-p (x)
  (and (listp x) (every (lambda (entry) (and (consp entry) (keywordp (car entry)))) x)))

(defun field (key alist)
  (cdr (assoc key alist)))

(defun exact-keys-p (alist keys)
  (and (alist-shape-p alist) (equal (mapcar #'car alist) keys)))

(defun nonempty-string-p (x)
  (and (stringp x) (> (length x) 0)))

(defun string-list-p (x)
  (and (listp x) x (every #'nonempty-string-p x)))

(defun nonce-p (x)
  (and (stringp x) (= (length x) 32)
       (every (lambda (c) (or (char<= #\0 c #\9) (char<= #\a c #\f))) x)))

(defun positive-integer-p (x) (and (integerp x) (> x 0)))

(defun policy-problem (p)
  (cond
    ((not (exact-keys-p p +policy-keys+)) :policy-schema)
    ((not (eql (field :version p) 1)) :policy-version)
    ((not (every #'nonempty-string-p
                 (list (field :delegator p) (field :subject p) (field :action p)
                       (field :cluster p) (field :mint p)))) :policy-types)
    ((not (string-list-p (field :rpc-ids p))) :policy-rpc)
    ((not (string-list-p (field :recipients p))) :policy-recipients)
    ((not (positive-integer-p (field :max-per-transaction p))) :policy-per-transaction)
    ((not (positive-integer-p (field :total-budget p))) :policy-total)
    ((or (> (field :total-budget p) +absolute-usdc-cap+)
         (> (field :max-per-transaction p) (field :total-budget p))) :policy-cap)
    ((not (and (positive-integer-p (field :max-ttl p))
               (<= (field :max-ttl p) 300))) :policy-ttl)
    (t nil)))

(defun deny (reason) (list :allowed nil :reason reason))
(defun allow () (list :allowed t :reason :allowed))

(defun decide% (policy state intent now)
  (let ((problem (policy-problem policy)))
    (when problem (return-from decide% (deny problem))))
  (when (state-halted state) (return-from decide% (deny :halted)))
  (unless (exact-keys-p intent +intent-keys+) (return-from decide% (deny :schema)))
  (unless (and (eql (field :version intent) 1)
               (every #'nonempty-string-p
                      (list (field :delegator intent) (field :subject intent)
                            (field :action intent) (field :cluster intent)
                            (field :rpc-id intent) (field :recipient intent)
                            (field :mint intent) (field :nonce intent))))
    (return-from decide% (deny :types)))
  (unless (and (integerp (field :amount intent))
               (integerp (field :issued-at intent))
               (integerp (field :not-after intent)) (integerp now))
    (return-from decide% (deny :types)))
  (unless (eql (field :version intent) 1) (return-from decide% (deny :version)))
  (unless (and (string= (field :delegator intent) (field :delegator policy))
               (string= (field :subject intent) (field :subject policy))
               (string= (field :action intent) (field :action policy))
               (string= (field :cluster intent) (field :cluster policy)))
    (return-from decide% (deny :capability-scope)))
  (unless (member (field :rpc-id intent) (field :rpc-ids policy) :test #'string=)
    (return-from decide% (deny :rpc-not-delegated)))
  (unless (string= (field :mint intent) (field :mint policy))
    (return-from decide% (deny :asset-not-delegated)))
  (unless (member (field :recipient intent) (field :recipients policy) :test #'string=)
    (return-from decide% (deny :recipient-not-delegated)))
  (unless ( nonce-p (field :nonce intent)) (return-from decide% (deny :nonce-format)))
  (let ((amount (field :amount intent))
        (issued (field :issued-at intent))
        (expiry (field :not-after intent)))
    (unless (> amount 0) (return-from decide% (deny :amount)))
    (when (> amount (field :max-per-transaction policy))
      (return-from decide% (deny :per-transaction-cap)))
    (when (> (+ (state-spent state) amount) (field :total-budget policy))
      (return-from decide% (deny :total-budget)))
    (when (> issued now) (return-from decide% (deny :future-issued-at)))
    (unless (and (> expiry issued) (<= (- expiry issued) (field :max-ttl policy)))
      (return-from decide% (deny :ttl-window)))
    (when (> now expiry) (return-from decide% (deny :stale-ttl)))
    (when (member (field :nonce intent) (state-nonces state) :test #'string=)
      (return-from decide% (deny :replay))))
  (allow))

(defun decide (policy state intent now)
  "Pure authorization; all malformed/adversarial input fails closed."
  (handler-case (decide% policy state intent now)
    (error () (deny :malformed))))

(defun policy-hash (policy) (sha256-hex (canonical policy)))

(defun safe-int (x) (if (integerp x) x 0))
(defun safe-string (x) (if (stringp x) x ""))

(defun append-event (state kind at payload)
  (unless (and (integerp at) (member kind '(:decision :halt :observation)))
    (error "Invalid event envelope"))
  (let* ((sequence (1+ (state-sequence state)))
         (previous (state-previous-hash state))
         (body (list (cons :sequence sequence) (cons :previous-hash previous)
                     (cons :kind kind) (cons :at at) (cons :payload payload)))
         (hash (sha256-hex (canonical body)))
         (event (append body (list (cons :hash hash))))
         (next (copy-state state)))
    (setf (state-sequence next) sequence (state-previous-hash next) hash)
    (values next event)))

(defun record-decision (policy state intent now)
  (let* ((result (decide policy state intent now))
         (allowed (getf result :allowed))
         (next (copy-state state))
         (nonce (safe-string (and (alist-shape-p intent) (field :nonce intent))))
         (amount (safe-int (and (alist-shape-p intent) (field :amount intent)))))
    (when allowed
      (incf (state-spent next) amount)
      (setf (state-nonces next) (append (state-nonces next) (list nonce))))
    (let ((payload (list (cons :result (if allowed "ALLOW" "DENY"))
                         (cons :reason (string-downcase (symbol-name (getf result :reason))))
                         (cons :nonce nonce) (cons :amount amount)
                         (cons :intent intent) (cons :policy-hash (policy-hash policy)))))
      (multiple-value-bind (chained event) (append-event next :decision now payload)
        (values chained result event)))))

(defun record-halt (policy state now reason detail)
  (check-type reason string) (check-type detail string)
  (if (state-halted state)
      (values state nil nil)
      (let ((next (copy-state state)))
        (setf (state-halted next) t (state-halt-reason next) reason)
        (multiple-value-bind (chained event)
            (append-event next :halt now
                          (list (cons :reason reason) (cons :detail detail)
                                (cons :policy-hash (policy-hash policy))))
          (values chained :halted event)))))

(defun apply-observation (policy state status nonce amount signature before after)
  (unless (exact-keys-p policy +policy-keys+) (error "Bad policy"))
  (unless (and (member status '("SUBMITTED" "CONFIRMED" "FAILED") :test #'string=)
               (nonce-p nonce) (member nonce (state-nonces state) :test #'string=)
               (nonempty-string-p signature)
               (every (lambda (x) (and (integerp x) (>= x 0)))
                      (list amount before after)))
    (error "Malformed or unapproved observation"))
  (let ((next (copy-state state)))
    (cond
      ((string= status "CONFIRMED")
       (unless (and (> amount 0) (>= before after)
                    (= (- before after) amount)
                    (not (member signature (state-signatures state) :test #'string=)))
         (error "Confirmation does not match balance delta or is duplicate"))
       (when (> (+ (state-confirmed state) amount) (field :total-budget policy))
         (error "Confirmed outflow exceeds total cap"))
       (incf (state-confirmed next) amount)
       (setf (state-signatures next) (append (state-signatures next) (list signature))))
      (t
       (unless (and (= amount 0) (= before 0) (= after 0))
         (error "Submitted/failed observations carry no balance delta"))))
    next))

(defun record-observation (policy state now status nonce amount signature before after)
  (let ((next (apply-observation policy state status nonce amount signature before after)))
    (multiple-value-bind (chained event)
        (append-event next :observation now
                      (list (cons :status status) (cons :nonce nonce) (cons :amount amount)
                            (cons :signature signature) (cons :before before) (cons :after after)
                            (cons :policy-hash (policy-hash policy))))
      (values chained :recorded event))))

(defun verify-body-hash (event expected-sequence expected-previous)
  (unless (exact-keys-p event +event-keys+) (error "Event schema"))
  (unless (and (eql (field :sequence event) expected-sequence)
               (string= (safe-string (field :previous-hash event)) expected-previous))
    (error "Sequence/previous-hash continuity failure"))
  (let ((body (butlast event)))
    (unless (string= (safe-string (field :hash event)) (sha256-hex (canonical body)))
      (error "Event hash mismatch"))))

(defun replay (policy events)
  "Verify every envelope and semantic transition; return reconstructed state or NIL,error."
  (handler-case
      (let ((state (initial-state)) (expected-hash (policy-hash policy)))
        (when (policy-problem policy) (error "Invalid policy"))
        (dolist (event events)
          (verify-body-hash event (1+ (state-sequence state)) (state-previous-hash state))
          (let ((kind (field :kind event)) (at (field :at event)) (payload (field :payload event)))
            (unless (integerp at) (error "Event timestamp"))
            (unless (alist-shape-p payload) (error "Payload schema"))
            (unless (string= (safe-string (field :policy-hash payload)) expected-hash)
              (error "Policy binding mismatch"))
            (case kind
              (:decision
               (unless (exact-keys-p payload
                                     '(:result :reason :nonce :amount :intent :policy-hash))
                 (error "Decision payload schema"))
               (let* ((intent (field :intent payload))
                      (result (decide policy state intent at))
                      (allowed (getf result :allowed))
                      (result-text (if allowed "ALLOW" "DENY"))
                      (reason-text (string-downcase (symbol-name (getf result :reason)))))
                 (unless (and (string= (safe-string (field :result payload)) result-text)
                              (string= (safe-string (field :reason payload)) reason-text)
                              (string= (safe-string (field :nonce payload))
                                       (safe-string (and (alist-shape-p intent) (field :nonce intent))))
                              (eql (field :amount payload)
                                   (safe-int (and (alist-shape-p intent) (field :amount intent)))))
                   (error "Decision does not reproduce"))
                 (when allowed
                   (incf (state-spent state) (field :amount intent))
                   (setf (state-nonces state)
                         (append (state-nonces state) (list (field :nonce intent)))))))
              (:halt
               (unless (exact-keys-p payload '(:reason :detail :policy-hash))
                 (error "HALT payload schema"))
               (when (state-halted state) (error "Duplicate HALT"))
               (unless (and (stringp (field :reason payload)) (stringp (field :detail payload)))
                 (error "HALT fields"))
               (setf (state-halted state) t (state-halt-reason state) (field :reason payload)))
              (:observation
               (unless (exact-keys-p payload
                                     '(:status :nonce :amount :signature :before :after :policy-hash))
                 (error "Observation payload schema"))
               (setf state (apply-observation policy state (field :status payload)
                                              (field :nonce payload) (field :amount payload)
                                              (field :signature payload) (field :before payload)
                                              (field :after payload))))
              (otherwise (error "Unknown event kind")))
            (setf (state-sequence state) (field :sequence event)
                  (state-previous-hash state) (field :hash event))))
        (values state nil))
    (error (e) (values nil (princ-to-string e)))))

(defun safe-read-one (stream)
  (let ((*read-eval* nil) (*package* (find-package :nhi-policy))
        (eof (gensym "EOF")))
    (let ((value (read stream nil eof)))
      (when (eq value eof) (error "Empty input"))
      (unless (eq (read stream nil eof) eof) (error "More than one form"))
      value)))

(defun read-policy-file (path)
  (with-open-file (in path :direction :input :external-format :utf-8)
    (safe-read-one in)))

(defun read-log (path)
  (if (not (probe-file path)) nil
      (with-open-file (in path :direction :input :external-format :utf-8)
        (let ((*read-eval* nil) (*package* (find-package :nhi-policy))
              (events nil) (eof (gensym "EOF")))
          (loop for event = (read in nil eof)
                until (eq event eof)
                do (push event events))
          (nreverse events)))))

(defun append-log-event (path event)
  (ensure-directories-exist path)
  (with-open-file (out path :direction :output :if-exists :append
                       :if-does-not-exist :create :external-format :utf-8)
    (write-string (canonical event) out) (terpri out) (finish-output out))
  event)

(defun verified-state (policy path)
  (multiple-value-bind (state error) (replay policy (read-log path))
    (when error (error "Audit replay failed: ~a" error))
    state))

(defun authorize-file (policy-path log-path intent now)
  (let ((policy (read-policy-file policy-path)))
    (let ((state (verified-state policy log-path)))
      (multiple-value-bind (next result event) (record-decision policy state intent now)
        (append-log-event log-path event)
        (values result next event)))))

(defun halt-file (policy-path log-path now reason detail)
  (let* ((policy (read-policy-file policy-path)) (state (verified-state policy log-path)))
    (multiple-value-bind (next result event) (record-halt policy state now reason detail)
      (when event (append-log-event log-path event))
      (values result next event))))

(defun observe-file (policy-path log-path now status nonce amount signature before after)
  (let* ((policy (read-policy-file policy-path)) (state (verified-state policy log-path)))
    (multiple-value-bind (next result event)
        (record-observation policy state now status nonce amount signature before after)
      (append-log-event log-path event)
      (values result next event))))

(defun verify-audit-file (policy-path log-path)
  (let* ((policy (read-policy-file policy-path)) (events (read-log log-path)))
    (multiple-value-bind (state error) (replay policy events)
      (if error (values nil error (length events))
          (values state nil (length events))))))
