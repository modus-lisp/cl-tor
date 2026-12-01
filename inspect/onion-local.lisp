;;;; inspect/onion-local.lisp — the offline end-to-end tests, each in its own process
;;;; against a fake Tor network on 127.0.0.1 (inspect/fake-tor-net.lisp).
;;;;
;;;;   inspect/onion-local-test.lisp           the SOCKS proxy, the onion client and hosting
;;;;   inspect/tor-transport-local-test.lisp   cl-transport's :TOR from worker threads
;;;;
;;;; PROCESSES, NOT THE IMAGE: each test owns a directory, a service and a dozen threads,
;;;; and ends with (exit :abort t); the fake network is a dozen more.  The test runs on
;;;; $LISP (sbcl or modus); the fake network always on an SBCL, $FAKE_TOR_LISP (default
;;;; sbcl), since it is test scaffolding written against sb-thread.  Each run keeps its guard
;;;; set in its own directory ($CL_TOR_GUARDS), never ~/.cl-tor.  Nothing listens afterwards.

(defpackage #:cl-tor.onion-local (:use #:cl) (:export #:run #:run-one))
(in-package #:cl-tor.onion-local)

(defparameter *tests* '("onion-local-test" "tor-transport-local-test"))

(defun lisp () (or (uiop:getenv "LISP") "sbcl"))
(defun fake-lisp () (or (uiop:getenv "FAKE_TOR_LISP") "sbcl"))

(defun inspect-file (name)
  (namestring (asdf:system-relative-pathname "cl-tor" (format nil "inspect/~a.lisp" name))))

(defun run-one (name)
  "Run inspect/NAME.lisp against a fresh fake network.  => T if it exited 0."
  (let* ((work (uiop:ensure-directory-pathname
                (format nil "~acl-tor-onion-~36r/" (uiop:temporary-directory) (random (expt 36 8) (make-random-state t)))))
         (portfile (namestring (merge-pathnames "ports" work)))
         (fake-log (merge-pathnames "fake.log" work))
         (fake nil))
    (ensure-directories-exist work)
    (format t "~&=== ~a (on ~a) ===~%" name (lisp)) (finish-output)
    (unwind-protect
         (progn
           (setf fake (uiop:launch-program
                       (list (fake-lisp) "--script" (inspect-file "fake-tor-net") portfile "600")
                       :output fake-log :error-output :output))
           (loop repeat 600
                 until (and (probe-file portfile)
                            (plusp (length (string-trim '(#\Space #\Newline)
                                                        (uiop:read-file-string portfile)))))
                 do (sleep 0.2))
           (unless (probe-file portfile)
             (format t "the fake network did not start:~%~a~%"
                     (ignore-errors (uiop:read-file-string fake-log)))
             (return-from run-one nil))
           ;; the child inherits these: where the fake network is, and a fresh guard set.
           ;; (Left set afterwards: the next run sets them again.)
           (setf (uiop:getenv "FAKE_TOR") (string-trim '(#\Newline) (uiop:read-file-string portfile))
                 (uiop:getenv "CL_TOR_GUARDS") (namestring (merge-pathnames "guards" work)))
           (let ((code (nth-value 2 (uiop:run-program
                                     (list (lisp) "--script" (inspect-file name))
                                     :output t :error-output t :ignore-error-status t))))
             (unless (eql code 0)
               (format t "~a exited ~a; the fake network's log:~%~a~%" name code
                       (ignore-errors (uiop:read-file-string fake-log))))
             (eql code 0)))
      (ignore-errors (delete-file portfile))      ; the fake network stops when it is gone
      (when fake
        (loop repeat 50 while (uiop:process-alive-p fake) do (sleep 0.1))
        (when (uiop:process-alive-p fake) (uiop:terminate-process fake))
        (uiop:wait-process fake))
      (uiop:delete-directory-tree work :validate t :if-does-not-exist :ignore))))

(defun run ()
  "Every offline end-to-end test.  Signals an error if any failed: test-op ignores what
PERFORM returns."
  (let ((failed (remove-if #'run-one *tests*)))
    (when failed (error "cl-tor end to end: ~{~a~^, ~} failed" failed))
    t))
