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

#include "jso_schema_validation_stack.h"
#include "jso_schema_validation_error.h"

#include "jso_schema_error.h"

#include "../jso.h"

/* Number of block pointers allocated together with the first block. */
#define JSO_SCHEMA_VALIDATION_STACK_FIRST_BLOCKS 8

/* Get the position at the index. */
static inline jso_schema_validation_position *jso_schema_validation_stack_at(
		const jso_schema_validation_stack *stack, size_t index)
{
	return &stack->blocks[index >> stack->block_bits][index & stack->block_mask];
}

/* Get the block pointers that are allocated together with the first block. */
static inline jso_schema_validation_position **jso_schema_validation_stack_first_blocks(
		const jso_schema_validation_stack *stack)
{
	return (jso_schema_validation_position **) stack->blocks[0]
			- JSO_SCHEMA_VALIDATION_STACK_FIRST_BLOCKS;
}

jso_rc jso_schema_validation_stack_init(
		jso_schema *schema, jso_schema_validation_stack *stack, size_t capacity)
{
	// the block size is the capacity rounded up to a power of two
	if (capacity > SIZE_MAX / 2 / sizeof(jso_schema_validation_position)) {
		jso_schema_error_format(
				schema, JSO_SCHEMA_ERROR_STACK_ALLOC, "Allocating stack positions failed");
		return JSO_FAILURE;
	}
	stack->block_bits = 0;
	while (((size_t) 1 << stack->block_bits) < capacity) {
		stack->block_bits++;
	}
	size_t block_size = (size_t) 1 << stack->block_bits;
	// the first block follows the block pointers in one allocation
	stack->blocks = jso_malloc(
			JSO_SCHEMA_VALIDATION_STACK_FIRST_BLOCKS * sizeof(jso_schema_validation_position *)
			+ block_size * sizeof(jso_schema_validation_position));
	if (stack->blocks == NULL) {
		jso_schema_error_format(
				schema, JSO_SCHEMA_ERROR_STACK_ALLOC, "Allocating stack positions failed");
		return JSO_FAILURE;
	}
	stack->blocks[0] = (jso_schema_validation_position *) (stack->blocks
			+ JSO_SCHEMA_VALIDATION_STACK_FIRST_BLOCKS);
	stack->root_schema = schema;
	stack->block_mask = block_size - 1;
	stack->block_count = 1;
	stack->block_capacity = JSO_SCHEMA_VALIDATION_STACK_FIRST_BLOCKS;
	stack->capacity = block_size;
	stack->size = 0;
	stack->last_separator = NULL;
	stack->depth = 0;

	return JSO_SUCCESS;
}

void jso_schema_validation_stack_clear(jso_schema_validation_stack *stack)
{
	// Free all errors in all positions before freeing the positions
	for (size_t i = 0; i < stack->size; i++) {
		jso_schema_validation_position *pos = jso_schema_validation_stack_at(stack, i);
		if (pos->errors != NULL) {
			jso_schema_validation_errors_free(pos->errors);
			pos->errors = NULL;
		}
	}
	jso_schema_validation_position **first_blocks = jso_schema_validation_stack_first_blocks(stack);
	for (size_t i = 1; i < stack->block_count; i++) {
		jso_free(stack->blocks[i]);
	}
	if (stack->blocks != first_blocks) {
		jso_free(stack->blocks);
	}
	jso_free(first_blocks);
}

jso_schema_validation_position *jso_schema_validation_stack_root_position(
		const jso_schema_validation_stack *stack)
{
	JSO_ASSERT_GT(stack->block_count, 0);
	return jso_schema_validation_stack_at(stack, 0);
}

/* Add a block. The positions in the existing blocks keep their address. */
static jso_rc jso_schema_validation_stack_grow(jso_schema_validation_stack *stack)
{
	if (stack->block_count == stack->block_capacity) {
		jso_schema_validation_position **blocks = NULL;
		if (stack->block_capacity <= SIZE_MAX / 2 / sizeof(jso_schema_validation_position *)) {
			blocks = jso_malloc(
					sizeof(jso_schema_validation_position *) * stack->block_capacity * 2);
		}
		if (blocks == NULL) {
			jso_schema_error_format(stack->root_schema, JSO_SCHEMA_ERROR_STACK_ALLOC,
					"Re-allocating stack positions failed");
			return JSO_FAILURE;
		}
		memcpy(blocks, stack->blocks,
				sizeof(jso_schema_validation_position *) * stack->block_count);
		if (stack->blocks != jso_schema_validation_stack_first_blocks(stack)) {
			jso_free(stack->blocks);
		}
		stack->blocks = blocks;
		stack->block_capacity *= 2;
	}
	size_t block_size = stack->block_mask + 1;
	stack->blocks[stack->block_count]
			= jso_malloc(block_size * sizeof(jso_schema_validation_position));
	if (stack->blocks[stack->block_count] == NULL) {
		jso_schema_error_format(stack->root_schema, JSO_SCHEMA_ERROR_STACK_ALLOC,
				"Re-allocating stack positions failed");
		return JSO_FAILURE;
	}
	stack->block_count++;
	stack->capacity += block_size;
	return JSO_SUCCESS;
}

/* Add a block if the stack is full. */
static inline jso_rc jso_schema_validation_stack_resize_if_needed(
		jso_schema_validation_stack *stack)
{
	if (stack->size < stack->capacity) {
		return JSO_SUCCESS;
	}
	return jso_schema_validation_stack_grow(stack);
}

static inline jso_schema_validation_position *jso_schema_validation_stack_next(
		jso_schema_validation_stack *stack)
{
	jso_schema_validation_position *position = jso_schema_validation_stack_at(stack, stack->size++);
	// clear position before use
	memset(position, 0, sizeof(jso_schema_validation_position));

	return position;
}

jso_schema_validation_position *jso_schema_validation_stack_push_basic(
		jso_schema_validation_stack *stack, jso_schema_value *current_value,
		jso_schema_validation_position *parent)
{
	if (jso_schema_validation_stack_resize_if_needed(stack) == JSO_FAILURE) {
		return NULL;
	}

	jso_schema_validation_position *next = jso_schema_validation_stack_next(stack);
	next->current_value = current_value;
	next->parent = parent;
	next->depth = stack->depth;
	if (stack->last_separator != NULL) {
		next->layer_start = stack->last_separator->layer_start + 1;
	}

	return next;
}

jso_schema_validation_position *jso_schema_validation_stack_push_composed(
		jso_schema_validation_stack *stack, jso_schema_value *current_value,
		jso_schema_validation_position *parent,
		jso_schema_validation_composition_type composition_type)
{
	if (jso_schema_validation_stack_resize_if_needed(stack) == JSO_FAILURE) {
		return NULL;
	}

	jso_schema_validation_position *next = jso_schema_validation_stack_next(stack);
	next->position_type = JSO_SCHEMA_VALIDATION_POSITION_COMPOSED;
	next->composition_type = composition_type;
	next->current_value = current_value;
	next->parent = parent;
	next->depth = stack->depth;
	if (stack->last_separator != NULL) {
		next->layer_start = stack->last_separator->layer_start + 1;
	}

	return next;
}

jso_schema_validation_position *jso_schema_validation_stack_push_separator(
		jso_schema_validation_stack *stack)
{
	if (jso_schema_validation_stack_resize_if_needed(stack) == JSO_FAILURE) {
		return NULL;
	}

	jso_schema_validation_position *next = jso_schema_validation_stack_next(stack);
	next->position_type = JSO_SCHEMA_VALIDATION_POSITION_SENTINEL;
	next->parent = stack->last_separator;
	// the layer start of a separator is its own index
	next->layer_start = stack->size - 1;
	stack->last_separator = next;
	stack->depth++;

	return next;
}

jso_schema_validation_position *jso_schema_validation_stack_pop(jso_schema_validation_stack *stack)
{
	if (stack->size == 0) {
		return NULL;
	}

	jso_schema_validation_position *pos = jso_schema_validation_stack_at(stack, --stack->size);

	// Clean up errors when popping - they should have been propagated already
	if (pos->errors != NULL) {
		jso_schema_validation_position_clear_errors(pos);
	}

	return pos;
}

/* Free errors of the positions from the index to the end of the stack. */
static void jso_schema_validation_stack_clear_errors_from(
		jso_schema_validation_stack *stack, size_t index)
{
	for (size_t i = index; i < stack->size; i++) {
		jso_schema_validation_position *pos = jso_schema_validation_stack_at(stack, i);
		if (pos->errors != NULL) {
			jso_schema_validation_position_clear_errors(pos);
		}
	}
}

void jso_schema_validation_stack_reset(jso_schema_validation_stack *stack)
{
	// Free errors in positions that will be discarded
	jso_schema_validation_stack_clear_errors_from(stack, stack->mark);
	stack->size = stack->mark;
}

void jso_schema_validation_stack_mark(jso_schema_validation_stack *stack)
{
	stack->mark = stack->size;
}

void jso_schema_validation_stack_layer_iterator_start(
		jso_schema_validation_stack *stack, jso_schema_validation_stack_layer_iterator *iterator)
{
	JSO_ASSERT_GT(stack->size, 0);
	iterator->start = iterator->index
			= stack->last_separator == NULL ? 0 : stack->last_separator->layer_start + 1;
}

jso_schema_validation_position *jso_schema_validation_stack_layer_iterator_next(
		jso_schema_validation_stack *stack, jso_schema_validation_stack_layer_iterator *iterator)
{
	if (iterator->index >= stack->size) {
		return NULL;
	}
	jso_schema_validation_position *pos = jso_schema_validation_stack_at(stack, iterator->index);
	if (JSO_SCHEMA_VALIDATION_POSITION_IS_SENTINEL(pos)) {
		return NULL;
	}
	iterator->index++;
	return pos;
}

void jso_schema_validation_stack_layer_reverse_iterator_start(
		jso_schema_validation_stack *stack, jso_schema_validation_stack_layer_iterator *iterator)
{
	JSO_ASSERT_GT(stack->size, 0);
	iterator->finished = false;
	iterator->start = iterator->index = stack->size;
}

jso_schema_validation_position *jso_schema_validation_stack_layer_reverse_iterator_next(
		jso_schema_validation_stack *stack, jso_schema_validation_stack_layer_iterator *iterator)
{
	if (iterator->finished) {
		return NULL;
	}
	jso_schema_validation_position *pos = jso_schema_validation_stack_at(stack, --iterator->index);
	bool is_sentinel = JSO_SCHEMA_VALIDATION_POSITION_IS_SENTINEL(pos);
	if (is_sentinel || iterator->index == 0) {
		iterator->finished = true;
		return is_sentinel ? NULL : pos;
	}
	return pos;
}

void jso_schema_validation_stack_layer_remove(jso_schema_validation_stack *stack)
{
	if (stack->last_separator != NULL) {
		size_t new_size = stack->last_separator->layer_start;

		// Free errors in positions that will be removed
		jso_schema_validation_stack_clear_errors_from(stack, new_size);

		stack->size = new_size;
		stack->depth--;
		stack->last_separator = stack->last_separator->parent;
	} else {
		// Free all errors when removing the entire stack
		jso_schema_validation_stack_clear_errors_from(stack, 0);
		stack->size = stack->depth = 0;
	}
}

void jso_schema_validation_stack_layer_reset_positions(jso_schema_validation_stack *stack)
{
	jso_schema_validation_stack_layer_iterator iterator;
	jso_schema_validation_position *pos;
	jso_schema_validation_stack_layer_iterator_start(stack, &iterator);
	while ((pos = jso_schema_validation_stack_layer_iterator_next(stack, &iterator))) {
		pos->validation_result = JSO_SCHEMA_VALIDATION_VALID;
		pos->validation_invalid_reason = JSO_SCHEMA_VALIDATION_INVALID_REASON_NONE;
		pos->is_final_validation_result = false;
		pos->count = 0;
		pos->one_of_valid = 0;
		pos->any_of_valid = 0;
		pos->type_valid = 0;
		pos->cond_if_valid = 0;
		pos->cond_if_validated = 0;
		pos->cond_then_valid = 0;
		pos->cond_then_validated = 0;
		pos->cond_else_valid = 0;
		pos->cond_else_validated = 0;
		pos->ref_loop = 0;
		pos->ref_loop_ignored = 0;
		pos->cond_then_loop = 0;
		pos->cond_else_loop = 0;

		// Clear any errors when resetting positions
		if (pos->errors != NULL) {
			jso_schema_validation_position_clear_errors(pos);
		}
	}
}
