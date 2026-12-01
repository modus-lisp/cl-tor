;;;; inspect/cli-test.lisp — the cl-tor command's argument handling, in the image.
;;;;
;;;; Calls CL-TOR.CLI:MAIN the way bin/cl-tor does, minus the process: no relay is
;;;; contacted, because every case here returns before the proxy starts.

(defpackage #:cl-tor.cli-test (:use #:cl) (:export #:run))
(in-package #:cl-tor.cli-test)

(defun call (&rest args)
  "MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (cl-tor.cli:main args))))))
    (values code out (get-output-stream-string err))))

(defun run ()
  (let ((fails 0))
    (flet ((check (name ok) (format t "  ~:[FAIL~;ok  ~]  ~a~%" ok name) (unless ok (incf fails))))
      (format t "~&=== cl-tor command ===~%")
      (dolist (flag '("--help" "-h"))
        (multiple-value-bind (code out) (call flag)
          (check (format nil "~a: usage on stdout, exit 0" flag)
                 (and (eql code 0) (search "usage: cl-tor" out)))))
      (multiple-value-bind (code out err) (call "not-a-port")
        (check "a non-numeric port: usage on stderr, exit 2"
               (and (eql code 2) (string= out "") (search "usage: cl-tor" err))))
      (multiple-value-bind (code) (call "70000")
        (check "a port out of range: exit 2" (eql code 2)))
      (multiple-value-bind (code) (call "9050" "9051")
        (check "two ports: exit 2" (eql code 2))))
    (when (plusp fails) (error "cl-tor command: ~d failures" fails))
    t))
