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
#include <stdio.h>
#include <stdlib.h>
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

/* Check that the schema is rejected with the message. */
static void check_schema_error(const char *json, const char *message)
{
	jso_schema schema;
	jso_value value;
	jso_parser_options options = { .max_depth = 1000 };

	assert_int_equal(JSO_SUCCESS, jso_parse_cstr(json, strlen(json), &options, &value));
	jso_schema_init(&schema);
	assert_int_equal(JSO_FAILURE, jso_schema_parse(&schema, &value));
	assert_string_equal(message, JSO_SCHEMA_ERROR_MESSAGE(&schema));
	jso_schema_clear(&schema);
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

/* A test for array items in composed schemas. */
static void test_jso_schema_validation_array_composition(void **state)
{
	(void) state; /* unused */

#define JSO_TEST_INT_ITEMS "{\"type\":\"array\",\"items\":{\"type\":\"integer\"}}"
#define JSO_TEST_STR_ITEMS "{\"type\":\"array\",\"items\":{\"type\":\"string\"}}"
	const char *ref = JSO_TEST_SCHEMA(
			"\"definitions\":{\"i\":" JSO_TEST_INT_ITEMS "},\"$ref\":\"#/definitions/i\"");
	const char *any_of = JSO_TEST_SCHEMA("\"anyOf\":[" JSO_TEST_INT_ITEMS "]");
	const char *one_of
			= JSO_TEST_SCHEMA("\"oneOf\":[" JSO_TEST_INT_ITEMS "," JSO_TEST_STR_ITEMS "]");
	const char *not = JSO_TEST_SCHEMA("\"not\":" JSO_TEST_INT_ITEMS);
	const char *cond = JSO_TEST_SCHEMA("\"if\":" JSO_TEST_INT_ITEMS ",\"else\":{\"maxItems\":1}");

	check(ref, "[1]", NULL);
	check(ref, "[\"x\"]", "Invalid validation type, expected int or double but received string");
	check(JSO_TEST_SCHEMA(
				  "\"definitions\":{\"i\":" JSO_TEST_INT_ITEMS "},\"$ref\":\"#/definitions/i\","
				  "\"type\":\"array\",\"items\":{\"type\":\"string\"},\"maxItems\":0"),
			"[1]", NULL);
	check(any_of, "[1]", NULL);
	check(any_of, "[\"x\"]", "No anyOf subschema was valid");
	check(one_of, "[\"x\"]", NULL);
	check(one_of, "[null]", "No oneOf subschema was valid");
	check(one_of, "[]", "More than one oneOf subschema was valid");
	check(not, "[\"x\"]", NULL);
	check(not, "[1]", "Negated valid validation");
	check(cond, "[1,2]", NULL);
	check(cond, "[\"x\",\"y\"]",
			"Array number of items is 2 which is greater than max number of items 1");
}

/* A test for keywords next to $ref that are ignored before draft 2019-09. */
static void test_jso_schema_validation_ref_siblings(void **state)
{
	(void) state; /* unused */

	const char *object = JSO_TEST_SCHEMA(
			"\"definitions\":{\"o\":{\"properties\":{\"a\":{\"type\":\"integer\"}}}},"
			"\"properties\":{\"x\":{\"$ref\":\"#/definitions/o\",\"type\":\"object\","
			"\"properties\":{\"a\":{\"type\":\"string\"}},\"maxProperties\":0,"
			"\"additionalProperties\":false}}");
	const char *type = JSO_TEST_SCHEMA(
			"\"definitions\":{\"a\":{}},\"properties\":{\"x\":{\"$ref\":\"#/definitions/a\","
			"\"type\":\"string\"}}");

	check(object, "{\"x\":{\"a\":1,\"b\":2}}", NULL);
	check(object, "{\"x\":{\"a\":\"y\"}}",
			"Invalid validation type, expected int or double but received string");
	check(type, "{\"x\":[1]}", NULL);
	check(type, "{\"x\":{\"a\":1}}", NULL);
	check(type, "{\"x\":1}", NULL);
	check(JSO_TEST_SCHEMA("\"definitions\":{\"a\":{}},\"dependencies\":{\"a\":{"
						  "\"$ref\":\"#/definitions/a\",\"type\":\"string\"}}"),
			"{\"a\":1}", NULL);
}

/* A test for boolean schemas of pattern properties. */
static void test_jso_schema_validation_pattern_properties_boolean(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA("\"patternProperties\":{\"^a\":true,\"^b\":false}");

	check(schema, "{\"a\":1,\"c\":1}", NULL);
	check(schema, "{\"a\":[1],\"a1\":{\"b\":1}}", NULL);
	check(schema, "{\"b\":1}", "Schema value is always invalid");
	check(schema, "{\"b\":[]}", "Schema value is always invalid");
	check(schema, "{\"b\":{}}", "Schema value is always invalid");
	check(JSO_TEST_SCHEMA("\"items\":true"), "[[1],{\"a\":[]}]", NULL);
	check(JSO_TEST_SCHEMA("\"items\":false"), "[[]]", "Schema value is always invalid");
}

/* A test for a reference in a typed subschema. */
static void test_jso_schema_validation_ref_base_uri(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA(
			"\"$id\":\"http://h/a\",\"definitions\":{\"i\":{\"type\":\"integer\"}},"
			"\"properties\":{\"x\":{\"$ref\":\"a#/definitions/i\"}}");

	check(schema, "{\"x\":1}", NULL);
	check(schema, "{\"x\":\"y\"}",
			"Invalid validation type, expected int or double but received string");
}

/* A test for a local reference if the base URI does not have any path. */
static void test_jso_schema_validation_ref_base_uri_host(void **state)
{
	(void) state; /* unused */

	const char *schema
			= JSO_TEST_SCHEMA("\"$id\":\"http://h\",\"definitions\":{\"i\":{\"type\":\"integer\"}},"
							  "\"properties\":{\"x\":{\"$ref\":\"#/definitions/i\"}}");

	check(schema, "{\"x\":1}", NULL);
	check(schema, "{\"x\":\"y\"}",
			"Invalid validation type, expected int or double but received string");
}

/* A test for a base URI that is shared by more than 65536 subschemas. */
static void test_jso_schema_validation_base_uri_shared(void **state)
{
	(void) state; /* unused */

	const char *start = JSO_TEST_SCHEMA(
			"\"$id\":\"http://h/a\",\"type\":\"object\",\"properties\":{\"p\":{}");
	// the closing brackets of the schema start are replaced by the rest of properties
	size_t start_len = strlen(start) - 1, size = start_len + 66000 * 16;
	char *schema = malloc(size);
	assert_non_null(schema);
	memcpy(schema, start, start_len);
	size_t len = start_len;
	for (int i = 0; i < 66000; i++) {
		len += snprintf(schema + len, size - len, ",\"p%d\":{}", i);
	}
	snprintf(schema + len, size - len, "}}");

	check(schema, "{\"p\":1}", NULL);
	free(schema);
}

/* A test for a reference with a fragment that is not a JSON pointer. */
static void test_jso_schema_validation_ref_invalid_pointer(void **state)
{
	(void) state; /* unused */

	check_schema_error(JSO_TEST_SCHEMA("\"properties\":{\"a\":{\"$ref\":\"#%s%n\"}}"),
			"JsonPointer must start with slash, pointer: %s%n");
}

/* A test for a reference to a subschema with its own base URI. */
static void test_jso_schema_validation_ref_subschema_base_uri(void **state)
{
	(void) state; /* unused */

	const char *external = "External references are not currently supported";

	check_schema_error(
			JSO_TEST_SCHEMA(
					"\"definitions\":{\"i\":{\"type\":\"integer\"}},\"properties\":{"
					"\"x\":{\"$id\":\"http://h/c\",\"definitions\":{\"i\":{\"type\":\"string\"}},"
					"\"properties\":{\"y\":{\"$ref\":\"http://h/c#/definitions/i\"}}}}"),
			external);
	check_schema_error(
			JSO_TEST_SCHEMA(
					"\"definitions\":{\"i\":{\"type\":\"integer\"}},\"properties\":{"
					"\"x\":{\"$id\":\"b.json\",\"definitions\":{\"i\":{\"type\":\"string\"}},"
					"\"allOf\":[{\"$ref\":\"#/definitions/i\"}]}}"),
			external);
	check_schema_error(
			JSO_TEST_SCHEMA("\"properties\":{\"x\":{\"$id\":\"http://h/c\",\"properties\":{"
							"\"y\":{\"$ref\":\"http://h/c#/properties/x\"}}}}"),
			external);
}

/* A test for a reference with a host and the scheme of the base URI. */
static void test_jso_schema_validation_ref_network_path(void **state)
{
	(void) state; /* unused */

	check_schema_error(JSO_TEST_SCHEMA("\"$id\":\"https://a.test//b.test/c\","
									   "\"definitions\":{\"i\":{\"type\":\"integer\"}},"
									   "\"$ref\":\"//b.test/c#/definitions/i\""),
			"External references are not currently supported");
}

/* A test for a reference to a value that is not a schema. */
static void test_jso_schema_validation_ref_not_schema(void **state)
{
	(void) state; /* unused */

	const char *message = "Reference does not point to a schema";

	check_schema_error(
			JSO_TEST_SCHEMA("\"definitions\":{\"n\":5},\"$ref\":\"#/definitions/n\""), message);
	check_schema_error(JSO_TEST_SCHEMA("\"properties\":{\"a\":{\"$ref\":\"#/properties/b\"},"
									   "\"b\":7}"),
			message);
	check(JSO_TEST_SCHEMA("\"definitions\":{\"f\":false},\"$ref\":\"#/definitions/f\""), "1",
			"Schema value is always invalid");
}

/* A test for a validation stack that grows while its positions are used. */
static void test_jso_schema_validation_stack_growth(void **state)
{
	(void) state; /* unused */

	char schema[2048];
	size_t len = snprintf(schema, sizeof(schema), "%s", JSO_TEST_SCHEMA("\"allOf\":["));
	// the closing bracket of the schema start is replaced by the subschemas
	len--;
	for (int i = 0; i < 64; i++) {
		len += snprintf(
				schema + len, sizeof(schema) - len, "%s{\"type\":\"integer\"}", i == 0 ? "" : ",");
	}
	snprintf(schema + len, sizeof(schema) - len, "]}");

	check(schema, "1", NULL);
	check(schema, "\"a\"", "Invalid validation type, expected int or double but received string");
}

/* A test for contains with if, then and else for each item. */
static void test_jso_schema_validation_contains_conditional(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA(
			"\"contains\":{\"if\":{\"type\":\"string\"},\"then\":true,\"else\":false}");

	check(schema, "[\"a\",1]", NULL);
	check(schema, "[1,\"a\"]", NULL);
	check(schema, "[1,2]", "Array does not contain item that validate against contains schema");
}

/* A test for a schema that refers to itself for a nested value. */
static void test_jso_schema_validation_ref_recursive(void **state)
{
	(void) state; /* unused */

	const char *schema
			= JSO_TEST_SCHEMA("\"required\":[\"v\"],\"properties\":{\"child\":{\"$ref\":\"#\"}}");

	check(schema, "{\"v\":1,\"child\":{\"v\":2,\"child\":{\"v\":3}}}", NULL);
	check(schema, "{\"v\":1,\"child\":{\"v\":2,\"child\":{}}}",
			"Object does not have required property with key v");

	schema = JSO_TEST_SCHEMA("\"definitions\":{\"node\":{\"type\":\"array\","
							 "\"items\":{\"$ref\":\"#/definitions/node\"}}},"
							 "\"$ref\":\"#/definitions/node\"");
	check(schema, "[[],[[]]]", NULL);
	check(schema, "[[],[1]]", "Invalid validation type, expected array but received int");
}

/* Check that validating the instance reaches a reference loop, after parsing and during parsing. */
static void check_ref_loop(const char *schema_json, const char *instance_json)
{
	jso_schema schema;
	jso_value instance;
	jso_parser_options options = { .max_depth = 1000 };

	parse_schema(&schema, schema_json);
	assert_int_equal(
			JSO_SUCCESS, jso_parse_cstr(instance_json, strlen(instance_json), &options, &instance));
	assert_int_equal(JSO_SCHEMA_VALIDATION_ERROR, jso_schema_validate(&schema, &instance));
	assert_int_equal(JSO_SCHEMA_ERROR_REFERENCE_RECURSIVE, JSO_SCHEMA_ERROR_TYPE(&schema));
	jso_value_clear(&instance);
	jso_schema_clear_error(&schema);

	options.schema = &schema;
	assert_int_equal(
			JSO_FAILURE, jso_parse_cstr(instance_json, strlen(instance_json), &options, &instance));
	assert_int_equal(JSO_TYPE_ERROR, JSO_TYPE(instance));
	assert_int_equal(JSO_ERROR_SCHEMA, JSO_EVAL(instance)->type);
	assert_string_equal("Reference loop does not validate any value",
			JSO_EVAL(instance)->schema_error->message);
	jso_value_clear(&instance);
	jso_schema_clear(&schema);
}

/* A test for references that apply a schema again to the same value. */
static void test_jso_schema_validation_ref_loop(void **state)
{
	(void) state; /* unused */

	check_ref_loop(JSO_TEST_SCHEMA("\"$ref\":\"#\""), "1");
	check_ref_loop(JSO_TEST_SCHEMA("\"definitions\":{\"a\":{\"$ref\":\"#/definitions/b\"},"
								   "\"b\":{\"$ref\":\"#/definitions/a\"}},"
								   "\"$ref\":\"#/definitions/a\""),
			"1");
	check_ref_loop(JSO_TEST_SCHEMA("\"anyOf\":[{\"type\":\"integer\"},{\"$ref\":\"#\"}]"), "1");
	check_ref_loop(JSO_TEST_SCHEMA("\"not\":{\"$ref\":\"#\"}"), "1");
	check_ref_loop(
			JSO_TEST_SCHEMA("\"properties\":{\"a\":{\"$ref\":\"#/properties/a\"}}"), "{\"a\":[1]}");
	check_ref_loop(JSO_TEST_SCHEMA("\"if\":true,\"then\":{\"$ref\":\"#\"}"), "1");
	check_ref_loop(JSO_TEST_SCHEMA("\"if\":false,\"else\":{\"$ref\":\"#\"}"), "1");
	check_ref_loop(JSO_TEST_SCHEMA("\"type\":\"object\",\"dependencies\":{\"x\":{\"$ref\":\"#\"}}"),
			"{\"x\":1}");
	check_ref_loop(JSO_TEST_SCHEMA("\"contains\":{\"$ref\":\"#/contains\"}"), "[1]");
	check_ref_loop(
			JSO_TEST_SCHEMA("\"contains\":{\"contains\":{\"$ref\":\"#/contains/contains\"}}"),
			"[[1]]");
	const char *contains = JSO_TEST_SCHEMA("\"contains\":{\"if\":{\"type\":\"string\"},"
										   "\"then\":{\"$ref\":\"#/contains\"},\"else\":false}");
	check_ref_loop(contains, "[\"a\",1]");
	check_ref_loop(contains, "[1,\"a\"]");
	check_ref_loop(JSO_TEST_SCHEMA("\"propertyNames\":{\"anyOf\":[{\"$ref\":\"#/propertyNames\"},"
								   "{\"type\":\"string\"}]}"),
			"{\"a\":1}");
}

/* A test for reference loops in subschemas that do not apply to the value. */
static void test_jso_schema_validation_ref_loop_not_applied(void **state)
{
	(void) state; /* unused */

	const char *schema = JSO_TEST_SCHEMA(
			"\"if\":false,\"then\":{\"$ref\":\"#\"},\"else\":{\"type\":\"integer\"}");
	check(schema, "42", NULL);
	check(schema, "\"a\"", "Invalid validation type, expected int or double but received string");
	check(JSO_TEST_SCHEMA("\"if\":true,\"then\":{\"type\":\"integer\"},\"else\":{\"$ref\":\"#\"}"),
			"42", NULL);
	check(JSO_TEST_SCHEMA("\"then\":{\"$ref\":\"#\"}"), "42", NULL);
	schema = JSO_TEST_SCHEMA(
			"\"type\":\"object\",\"dependencies\":{\"x\":{\"$ref\":\"#\"}},\"required\":[\"y\"]");
	check(schema, "{\"y\":1}", NULL);
	check(schema, "{}", "Object does not have required property with key y");
	check(JSO_TEST_SCHEMA("\"type\":\"object\",\"dependencies\":{\"x\":{\"if\":true,"
						  "\"then\":{\"$ref\":\"#\"}}}"),
			"{}", NULL);
	check(JSO_TEST_SCHEMA("\"contains\":{\"if\":{\"type\":\"string\"},"
						  "\"then\":{\"$ref\":\"#/contains\"},\"else\":false}"),
			"[1,2]", "Array does not contain item that validate against contains schema");
	check(JSO_TEST_SCHEMA(
				  "\"definitions\":{\"a\":{\"type\":\"integer\"}},"
				  "\"allOf\":[{\"$ref\":\"#/definitions/a\"},{\"$ref\":\"#/definitions/a\"}]"),
			"1", NULL);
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
		cmocka_unit_test(test_jso_schema_validation_array_composition),
		cmocka_unit_test(test_jso_schema_validation_ref_siblings),
		cmocka_unit_test(test_jso_schema_validation_pattern_properties_boolean),
		cmocka_unit_test(test_jso_schema_validation_ref_base_uri),
		cmocka_unit_test(test_jso_schema_validation_ref_base_uri_host),
		cmocka_unit_test(test_jso_schema_validation_base_uri_shared),
		cmocka_unit_test(test_jso_schema_validation_ref_invalid_pointer),
		cmocka_unit_test(test_jso_schema_validation_ref_subschema_base_uri),
		cmocka_unit_test(test_jso_schema_validation_ref_network_path),
		cmocka_unit_test(test_jso_schema_validation_ref_not_schema),
		cmocka_unit_test(test_jso_schema_validation_stack_growth),
		cmocka_unit_test(test_jso_schema_validation_contains_conditional),
		cmocka_unit_test(test_jso_schema_validation_ref_recursive),
		cmocka_unit_test(test_jso_schema_validation_ref_loop),
		cmocka_unit_test(test_jso_schema_validation_ref_loop_not_applied),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
