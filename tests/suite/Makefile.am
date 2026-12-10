AM_CFLAGS = -Wall -std=c11 -I$(top_srcdir)/src

check_PROGRAMS = jso_suite_test

TESTS = jso_suite_test

AM_TESTS_ENVIRONMENT = JSO_SUITE_DIR='$(srcdir)'; export JSO_SUITE_DIR;

jso_suite_test_LDADD = ../../src/libjso.a
