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

#include "../../../src/schema/jso_schema_validation_stack.h"
#include "../../../src/schema/jso_schema_error.h"
#include "../../../src/jso_schema.h"
#include "../../../src/jso.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

/* Number of allocations that succeed before the next one fails, or -1 to never fail. */
static int allocations_before_failure = -1;

static jso_bool allocation_fails(void)
{
	if (allocations_before_failure < 0) {
		return false;
	}
	if (allocations_before_failure == 0) {
		allocations_before_failure = -1;
		return true;
	}
	allocations_before_failure--;
	return false;
}

void *__real_malloc(size_t size);
void *__real_realloc(void *ptr, size_t size);

void *__wrap_malloc(size_t size)
{
	return allocation_fails() ? NULL : __real_malloc(size);
}

void *__wrap_realloc(void *ptr, size_t size)
{
	return allocation_fails() ? NULL : __real_realloc(ptr, size);
}

static jso_schema_value values[16];

/* A test for positions and layers that cross block boundaries. */
static void test_jso_schema_validation_stack_blocks(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_schema_validation_stack stack;
	jso_schema_validation_stack_layer_iterator iterator;
	jso_schema_validation_position *positions[8];

	jso_schema_init(&schema);
	assert_int_equal(JSO_SUCCESS, jso_schema_validation_stack_init(&schema, &stack, 2));

	positions[0] = jso_schema_validation_stack_push_basic(&stack, &values[0], NULL);
	positions[1] = jso_schema_validation_stack_push_composed(
			&stack, &values[1], positions[0], JSO_SCHEMA_VALIDATION_COMPOSITION_ALL);
	// the separator is the first position of the second block
	positions[2] = jso_schema_validation_stack_push_separator(&stack);
	positions[3] = jso_schema_validation_stack_push_basic(&stack, &values[3], positions[0]);
	positions[4] = jso_schema_validation_stack_push_basic(&stack, &values[4], positions[1]);
	positions[5] = jso_schema_validation_stack_push_composed(
			&stack, &values[5], positions[3], JSO_SCHEMA_VALIDATION_COMPOSITION_ANY);
	positions[6] = jso_schema_validation_stack_push_separator(&stack);
	positions[7] = jso_schema_validation_stack_push_basic(&stack, &values[7], positions[5]);

	assert_int_equal(8, stack.size);
	assert_int_equal(4, stack.block_count);
	assert_ptr_equal(positions[0], jso_schema_validation_stack_root_position(&stack));
	assert_ptr_equal(positions[6], stack.last_separator);
	assert_ptr_equal(positions[2], positions[6]->parent);
	assert_int_equal(2, stack.depth);
	for (int i = 0; i < 8; i++) {
		assert_non_null(positions[i]);
		if (i != 2 && i != 6) {
			assert_ptr_equal(&values[i], positions[i]->current_value);
		}
	}
	assert_ptr_equal(positions[5], positions[7]->parent);

	jso_schema_validation_stack_layer_iterator_start(&stack, &iterator);
	assert_ptr_equal(
			positions[7], jso_schema_validation_stack_layer_iterator_next(&stack, &iterator));
	assert_null(jso_schema_validation_stack_layer_iterator_next(&stack, &iterator));

	jso_schema_validation_stack_layer_remove(&stack);
	assert_int_equal(6, stack.size);
	assert_ptr_equal(positions[2], stack.last_separator);

	jso_schema_validation_stack_layer_iterator_start(&stack, &iterator);
	for (int i = 3; i <= 5; i++) {
		assert_ptr_equal(
				positions[i], jso_schema_validation_stack_layer_iterator_next(&stack, &iterator));
	}
	assert_null(jso_schema_validation_stack_layer_iterator_next(&stack, &iterator));

	jso_schema_validation_stack_layer_reverse_iterator_start(&stack, &iterator);
	for (int i = 5; i >= 3; i--) {
		assert_ptr_equal(positions[i],
				jso_schema_validation_stack_layer_reverse_iterator_next(&stack, &iterator));
	}
	assert_null(jso_schema_validation_stack_layer_reverse_iterator_next(&stack, &iterator));

	jso_schema_validation_stack_layer_remove(&stack);
	assert_int_equal(2, stack.size);
	assert_null(stack.last_separator);
	assert_int_equal(0, stack.depth);

	jso_schema_validation_stack_layer_reverse_iterator_start(&stack, &iterator);
	assert_ptr_equal(positions[1],
			jso_schema_validation_stack_layer_reverse_iterator_next(&stack, &iterator));
	assert_ptr_equal(positions[0],
			jso_schema_validation_stack_layer_reverse_iterator_next(&stack, &iterator));
	assert_null(jso_schema_validation_stack_layer_reverse_iterator_next(&stack, &iterator));

	// the blocks are reused
	assert_ptr_equal(positions[2], jso_schema_validation_stack_push_separator(&stack));
	assert_int_equal(4, stack.block_count);

	jso_schema_validation_stack_clear(&stack);
	jso_schema_clear(&schema);
}

/* A test for a capacity that is not a power of two. */
static void test_jso_schema_validation_stack_block_size(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_schema_validation_stack stack;

	jso_schema_init(&schema);
	assert_int_equal(JSO_SUCCESS, jso_schema_validation_stack_init(&schema, &stack, 3));
	for (int i = 0; i < 9; i++) {
		assert_non_null(jso_schema_validation_stack_push_basic(&stack, &values[i], NULL));
	}
	assert_int_equal(3, stack.block_count);
	jso_schema_validation_stack_clear(&stack);
	jso_schema_clear(&schema);
}

/* A test for allocation failures when the stack grows. */
static void test_jso_schema_validation_stack_alloc_failure(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_schema_validation_stack stack;

	jso_schema_init(&schema);
	assert_int_equal(JSO_SUCCESS, jso_schema_validation_stack_init(&schema, &stack, 1));
	jso_schema_validation_position *root
			= jso_schema_validation_stack_push_basic(&stack, &values[0], NULL);

	allocations_before_failure = 0;
	assert_null(jso_schema_validation_stack_push_basic(&stack, &values[1], root));
	assert_int_equal(JSO_SCHEMA_ERROR_STACK_ALLOC, JSO_SCHEMA_ERROR_TYPE(&schema));
	jso_schema_clear_error(&schema);
	assert_int_equal(1, stack.size);
	assert_int_equal(1, stack.block_count);

	for (int i = 1; i < 8; i++) {
		assert_non_null(jso_schema_validation_stack_push_basic(&stack, &values[i], root));
	}
	assert_int_equal(8, stack.block_count);

	// the blocks array is full so it is moved before a block is allocated
	allocations_before_failure = 0;
	assert_null(jso_schema_validation_stack_push_basic(&stack, &values[8], root));
	assert_int_equal(JSO_SCHEMA_ERROR_STACK_ALLOC, JSO_SCHEMA_ERROR_TYPE(&schema));
	jso_schema_clear_error(&schema);

	allocations_before_failure = 1;
	assert_null(jso_schema_validation_stack_push_basic(&stack, &values[8], root));
	assert_int_equal(JSO_SCHEMA_ERROR_STACK_ALLOC, JSO_SCHEMA_ERROR_TYPE(&schema));
	jso_schema_clear_error(&schema);
	assert_int_equal(8, stack.size);
	assert_int_equal(8, stack.block_count);

	for (int i = 8; i < 16; i++) {
		assert_non_null(jso_schema_validation_stack_push_basic(&stack, &values[i], root));
	}
	assert_int_equal(16, stack.size);
	assert_int_equal(16, stack.block_count);
	assert_ptr_equal(root, jso_schema_validation_stack_root_position(&stack));

	jso_schema_validation_stack_clear(&stack);
	jso_schema_clear(&schema);
}

/* A test for a capacity that does not fit in memory. */
static void test_jso_schema_validation_stack_capacity_overflow(void **state)
{
	(void) state; /* unused */

	jso_schema schema;
	jso_schema_validation_stack stack;

	jso_schema_init(&schema);
	assert_int_equal(JSO_FAILURE, jso_schema_validation_stack_init(&schema, &stack, SIZE_MAX));
	assert_int_equal(JSO_SCHEMA_ERROR_STACK_ALLOC, JSO_SCHEMA_ERROR_TYPE(&schema));
	jso_schema_clear(&schema);
}

int main(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_jso_schema_validation_stack_blocks),
		cmocka_unit_test(test_jso_schema_validation_stack_block_size),
		cmocka_unit_test(test_jso_schema_validation_stack_alloc_failure),
		cmocka_unit_test(test_jso_schema_validation_stack_capacity_overflow),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
