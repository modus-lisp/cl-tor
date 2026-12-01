;;;; src/cli.lisp — the `cl-tor' command: a local SOCKS5 proxy onto the Tor network.
;;;;
;;;; Each connection builds its own fresh 3-hop circuit from the live consensus.
;;;;
;;;; MAIN takes the argument list and RETURNS an exit code; it never quits.  bin/cl-tor
;;;; quits with what it returns, and the tests call it in the image -- which is also how a
;;;; Lisp machine with no shell runs it: (cl-tor.cli:main '("--help")).

(defpackage #:cl-tor.cli
  (:use #:cl)
  (:local-nicknames (#:socks #:cl-tor.socks))
  (:export #:main #:usage))

(in-package #:cl-tor.cli)

(defun usage (stream)
  (format stream "usage: cl-tor [PORT]

Run a SOCKS5 proxy on 127.0.0.1:PORT (default 9050) that carries each connection
over its own fresh 3-hop Tor circuit, built from the live consensus.  Runs until
interrupted.  Then, for example:
  curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip

options:
  -h, --help   this text

environment:
  LISP         the Lisp bin/cl-tor runs on (default: sbcl)
"))

(defun parse-port (s)
  (let ((n (ignore-errors (parse-integer s))))
    (and n (<= 1 n 65535) n)))

(defun main (args)
  (cond ((intersection args '("-h" "--help") :test #'string=)
         (usage *standard-output*) 0)
        ((or (> (length args) 1) (and args (not (parse-port (first args)))))
         (format *error-output* "cl-tor: expected at most one port (1-65535), got ~{~s~^ ~}~%~%" args)
         (usage *error-output*) 2)
        (t (handler-case
               (let ((port (if args (parse-port (first args)) 9050)))
                 (socks:run-proxy
                  :port port
                  :on-listening (lambda (p)
                                  (format t "~&[cl-tor] SOCKS5 on 127.0.0.1:~d~%" p)
                                  (finish-output)))
                 0)
             (error (e) (format *error-output* "~&cl-tor: ~a~%" e) 1)))))
