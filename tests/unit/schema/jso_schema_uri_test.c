/*
 * Copyright (c) 2026 JSO authors. All rights reserved.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 *
 */

#include "../../../src/jso_schema.h"
#include "../../../src/schema/jso_schema_uri.h"
#include "../../../src/jso.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

static void check(const char *parent, const char *uri, const char *expected)
{
	jso_schema schema;
	jso_schema_uri parent_uri = { 0 }, current_uri = { 0 };

	jso_schema_init(&schema);
	if (parent != NULL) {
		jso_string *parent_str = jso_string_create_from_cstr(parent);
		assert_int_equal(JSO_SUCCESS, jso_schema_uri_parse(&schema, &parent_uri, parent_str));
		jso_string_free(parent_str);
	}
	jso_string *uri_str = jso_string_create_from_cstr(uri);
	assert_int_equal(JSO_SUCCESS, jso_schema_uri_set(&schema, &current_uri, &parent_uri, uri_str));
	assert_string_equal(expected, JSO_STRING_VAL(JSO_SCHEMA_URI_STR(current_uri)));
	assert_int_equal(strlen(expected), JSO_STRING_LEN(JSO_SCHEMA_URI_STR(current_uri)));
	const char *fragment = strchr(expected, '#');
	assert_int_equal(fragment == NULL ? -1 : fragment - expected,
			JSO_SCHEMA_URI_FRAGMENT_START(current_uri));
	jso_string_free(uri_str);
	jso_schema_uri_clear(&current_uri);
	jso_schema_uri_clear(&parent_uri);
	jso_schema_clear(&schema);
}

/* A test for setting of URI that is relative to the parent. */
static void test_jso_schema_uri_set_relative(void **state)
{
	(void) state; /* unused */

	check("http://h/a", "b.json", "http://h/b.json");
	check("http://h/a/b", "c.json", "http://h/a/c.json");
	check("http://h/a/", "b.json", "http://h/a/b.json");
	check("http://h/a#/x/y", "b.json", "http://h/b.json");
	check("a/b.json", "c.json", "a/c.json");
	check("a.json", "b.json", "b.json");
	check("http://h", "b.json", "http://h/b.json");
	check("http://h#x/y", "b.json", "http://h/b.json");
	check("http://h?q=/x", "b.json", "http://h/b.json");
	check("http://h/a?q=/x", "b.json", "http://h/b.json");
	check("http://h/a", "b.json?q=/x#/y", "http://h/b.json?q=/x#/y");
}

/* A test for setting of URI with absolute path, host or just fragment. */
static void test_jso_schema_uri_set_absolute(void **state)
{
	(void) state; /* unused */

	check("http://h/a/b", "/c", "http://h/c");
	check("http://h/a", "http://g/b", "http://g/b");
	check("http://h/a#x", "#y", "http://h/a#y");
	check("http://h#x", "/c", "http://h/c");
	check("http://h?q=/x", "/c", "http://h/c");
	check("http://h", "#/a/b", "http://h#/a/b");
	check("http://h#", "#/a/b", "http://h#/a/b");
	check("http://h?q=/x", "#/a/b", "http://h?q=/x#/a/b");
	check("http://h/a", "#/a://b", "http://h/a#/a://b");
	check("http://h/a?q#x", "", "http://h/a?q");
	check("http://h/a?q#x", "?r", "http://h/a?r");
	check("https://h/a", "//g/b", "https://g/b");
	check("https://h/a", "//g", "https://g");
}

/* A test for setting of URI if the parent does not have any. */
static void test_jso_schema_uri_set_no_parent_uri(void **state)
{
	(void) state; /* unused */

	check(NULL, "b.json", "b.json");
	check(NULL, "/b", "/b");
	check(NULL, "#x", "#x");
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_jso_schema_uri_set_relative),
		cmocka_unit_test(test_jso_schema_uri_set_absolute),
		cmocka_unit_test(test_jso_schema_uri_set_no_parent_uri),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
