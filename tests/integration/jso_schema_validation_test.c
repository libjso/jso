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

#include "../../src/jso_parser.h"
#include "../../src/jso_schema.h"
#include "../../src/schema/jso_schema_error.h"
#include "../../src/jso.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

#define JSO_TEST_SCHEMA(_body) "{\"$schema\":\"http://json-schema.org/draft-07/schema#\"," _body "}"

static void parse_schema(jso_schema *schema, const char *json)
{
	jso_value value;
	jso_parser_options options = { .max_depth = 1000 };

	assert_int_equal(JSO_SUCCESS, jso_parse_cstr(json, strlen(json), &options, &value));
	jso_schema_init(schema);
	assert_int_equal(JSO_SUCCESS, jso_schema_parse(schema, &value));
	jso_value_clear(&value);
}

/* Validate the instance after parsing and during parsing. */
static void check(const char *schema_json, const char *instance_json, const char *message)
{
	jso_schema schema;
	jso_value instance;
	jso_parser_options options = { .max_depth = 1000 };

	parse_schema(&schema, schema_json);
	assert_int_equal(
			JSO_SUCCESS, jso_parse_cstr(instance_json, strlen(instance_json), &options, &instance));
	if (message == NULL) {
		assert_int_equal(JSO_SCHEMA_VALIDATION_VALID, jso_schema_validate(&schema, &instance));
		assert_false(jso_schema_error_is_set(&schema));
	} else {
		assert_int_equal(JSO_SCHEMA_VALIDATION_INVALID, jso_schema_validate(&schema, &instance));
		assert_true(jso_schema_error_is_validation(&schema));
		assert_string_equal(message, JSO_SCHEMA_ERROR_MESSAGE(&schema));
	}
	jso_value_clear(&instance);
	jso_schema_clear_error(&schema);

	options.schema = &schema;
	jso_rc rc = jso_parse_cstr(instance_json, strlen(instance_json), &options, &instance);
	if (message == NULL) {
		assert_int_equal(JSO_SUCCESS, rc);
	} else {
		assert_int_equal(JSO_FAILURE, rc);
		assert_int_equal(JSO_TYPE_ERROR, JSO_TYPE(instance));
		assert_int_equal(JSO_ERROR_SCHEMA, JSO_EVAL(instance)->type);
		assert_string_equal(message, JSO_EVAL(instance)->schema_error->message);
	}
	jso_value_clear(&instance);
	jso_schema_clear(&schema);
}

/* A test for errors reported from the root and nested positions. */
static void test_jso_schema_validation_error_nested(void **state)
{
	(void) state; /* unused */

	check(JSO_TEST_SCHEMA("\"minimum\":4"), "3.5", "Value 3.5 is lower than minimum value 4");
	check(JSO_TEST_SCHEMA("\"properties\":{\"a\":{\"items\":{\"type\":\"null\"}}}"),
			"{\"a\":[null,1]}", "Invalid validation type, expected null but received int");
	check(JSO_TEST_SCHEMA("\"required\":[\"b\"],\"properties\":{\"a\":{\"anyOf\":["
						  "{\"required\":[\"x\"]},{\"required\":[\"y\"]}]}}"),
			"{\"a\":{},\"b\":1}", "No anyOf subschema was valid");
}

/* A test for an error of a dependency with a valid alternative. */
static void test_jso_schema_validation_error_dependency(void **state)
{
	(void) state; /* unused */

	check(JSO_TEST_SCHEMA("\"dependencies\":{\"a\":{\"allOf\":[{\"required\":[\"z\"]}],"
						  "\"anyOf\":[{\"type\":\"object\"}]}}"),
			"{\"a\":1}", "Object does not have required property with key z");
	check(JSO_TEST_SCHEMA("\"dependencies\":{\"a\":{\"anyOf\":[{\"type\":\"object\"},"
						  "{\"required\":[\"x\"]}],\"if\":{\"type\":\"object\"},"
						  "\"then\":{\"required\":[\"z\"]}}}"),
			"{\"a\":1}", "Object does not have required property with key z");
}

/* A test for a schema that is used again after an error. */
static void test_jso_schema_validation_error_reuse(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_value instance;
	jso_parser_options options = { .max_depth = 1000 };

	parse_schema(&schema, JSO_TEST_SCHEMA("\"minimum\":4"));
	JSO_VALUE_SET_INT(instance, 3);
	assert_int_equal(JSO_SCHEMA_VALIDATION_INVALID, jso_schema_validate(&schema, &instance));
	assert_true(jso_schema_error_is_set(&schema));
	options.schema = &schema;
	assert_int_equal(JSO_SUCCESS, jso_parse_cstr("5", 1, &options, &instance));
	assert_false(jso_schema_error_is_set(&schema));
	jso_value_clear(&instance);
	jso_schema_clear(&schema);
}

/* A test for a syntax error after an invalid value. */
static void test_jso_schema_validation_error_syntax(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_value instance;
	jso_parser_options options = { .max_depth = 1000 };

	parse_schema(&schema, JSO_TEST_SCHEMA("\"type\":\"string\""));
	options.schema = &schema;
	assert_int_equal(JSO_FAILURE, jso_parse_cstr("3.5 x", 5, &options, &instance));
	assert_int_equal(JSO_TYPE_ERROR, JSO_TYPE(instance));
	assert_int_not_equal(JSO_ERROR_SCHEMA, JSO_EVAL(instance)->type);
	jso_value_clear(&instance);
	jso_schema_clear(&schema);
}

/* A test for errors of conditional branches. */
static void test_jso_schema_validation_error_conditional(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA("\"if\":{\"type\":\"integer\"},\"then\":{\"minimum\":5},"
										 "\"else\":{\"maxLength\":1}");

	check(schema, "6", NULL);
	check(schema, "\"a\"", NULL);
	check(schema, "4", "Value 4 is lower than minimum value 5");
	check(schema, "\"ab\"", "String length 2 is greater than maximum length 1");

	// both branches fail
	schema = JSO_TEST_SCHEMA("\"if\":{\"type\":\"integer\"},\"then\":{\"enum\":[1]},"
							 "\"else\":{\"const\":\"x\"}");
	check(schema, "2", "Instance value not found in enum values");
	check(schema, "\"y\"", "Instance value is not equal to const value");
}

/* A test for type specific failure of a keyword that implies several types. */
static void test_jso_schema_validation_error_type_any(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA("\"minimum\":4,\"minLength\":2");

	check(schema, "true", NULL);
	check(schema, "\"ab\"", NULL);
	check(schema, "\"a\"", "String length 1 is lower than minimum length 2");
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_jso_schema_validation_error_nested),
		cmocka_unit_test(test_jso_schema_validation_error_dependency),
		cmocka_unit_test(test_jso_schema_validation_error_reuse),
		cmocka_unit_test(test_jso_schema_validation_error_syntax),
		cmocka_unit_test(test_jso_schema_validation_error_conditional),
		cmocka_unit_test(test_jso_schema_validation_error_type_any),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
