/*
 * Copyright (c) 2023-2025 Jakub Zelenka. All rights reserved.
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

/**
 * @file jso_schema_validation_value.h
 * @brief JsonSchema validation of values.
 */

#ifndef JSO_SCHEMA_VALIDATION_VALUE_H
#define JSO_SCHEMA_VALIDATION_VALUE_H

#include "../jso_schema.h"

typedef jso_schema_validation_result (*jso_schema_validation_value_callback)(jso_schema *schema,
		jso_schema_validation_stack *stack, jso_schema_validation_position *pos,
		jso_virt_value *instance);

jso_schema_validation_result jso_schema_validation_value(jso_schema *schema,
		jso_schema_validation_stack *stack, jso_schema_validation_position *pos,
		jso_virt_value *instance);

static jso_bool inline jso_schema_value_is_type_of(
		jso_schema_value *value, jso_schema_value_type type)
{
	return JSO_SCHEMA_VALUE_TYPE_P(value) == type
			|| JSO_SCHEMA_VALUE_TYPE_P(value) == JSO_SCHEMA_VALUE_TYPE_MIXED;
}

/* Boolean schema applies to any type and its result is set when the value ends. */
static inline jso_bool jso_schema_value_is_boolean(jso_schema_value *value)
{
	return JSO_SCHEMA_VALUE_TYPE_P(value) == JSO_SCHEMA_VALUE_TYPE_OBJECT_BOOLEAN;
}

/* Keywords next to $ref are ignored before draft 2019-09. */
static inline jso_bool jso_schema_value_is_ref_only(jso_schema *schema, jso_schema_value *value)
{
	return JSO_SCHEMA_VALUE_REF_P(value) != NULL
			&& schema->version < JSO_SCHEMA_VERSION_DRAFT_2019_09;
}

#endif /* JSO_SCHEMA_VALIDATION_VALUE_H */
