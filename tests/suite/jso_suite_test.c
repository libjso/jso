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

/*
 * Runner of the official JSON Schema Test Suite.
 *
 * Usage: jso_suite_test [--update] [--verbose]
 *
 * The directory with the suite and the lists of known failures is taken from JSO_SUITE_DIR. Each
 * test runs in its own process. The run fails if a test that is not listed fails or if a listed
 * test passes, fails in another way or does not exist. The option --update writes the lists.
 */

#define _GNU_SOURCE

#include "../../src/io/jso_io_file.h"
#include "../../src/jso_encoder.h"
#include "../../src/jso_parser.h"
#include "../../src/jso_schema.h"
#include "../../src/jso.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define SUITE_EXIT_SKIP 77
#define SUITE_CPU_SECONDS 2
/* Wall clock limit for a test that does not use CPU. */
#define SUITE_TIMEOUT_SECONDS 60
#define SUITE_MAX_JOBS 8
#define SUITE_DRAFT_COUNT 5

typedef enum {
	SUITE_OK,
	SUITE_WRONG,
	SUITE_SCHEMA,
	/* valid result but the validation during parsing could not be run */
	SUITE_NOT_STREAMED,
	SUITE_CRASH,
	SUITE_TIMEOUT
} suite_outcome;

static const char *const suite_outcome_names[]
		= { "ok", "wrong", "schema", "nostream", "crash", "timeout" };

/* Exit status of the test process is the base plus the outcome. */
#define SUITE_EXIT_BASE 40

typedef struct {
	const char *name;
	int release;
	jso_schema_version version;
} suite_draft;

static const suite_draft suite_drafts[SUITE_DRAFT_COUNT] = {
	{ "draft-04", 4, JSO_SCHEMA_VERSION_DRAFT_04 },
	{ "draft-06", 6, JSO_SCHEMA_VERSION_DRAFT_06 },
	{ "draft-07", 7, JSO_SCHEMA_VERSION_DRAFT_07 },
	{ "draft-2019-09", 2019, JSO_SCHEMA_VERSION_DRAFT_2019_09 },
	{ "draft-2020-12", 2020, JSO_SCHEMA_VERSION_DRAFT_2020_12 },
};

typedef struct {
	int draft;
	char *key;
	jso_value *schema;
	jso_value *data;
	bool valid;
	suite_outcome outcome;
	suite_outcome known;
} suite_case;

static suite_case *suite_cases;
static size_t suite_case_count, suite_case_capacity;
static int suite_skipped_tags;
static jso_value **suite_roots;
static size_t suite_root_count;

static void suite_fatal(const char *what, const char *detail)
{
	fprintf(stderr, "%s: %s\n", what, detail);
	exit(1);
}

static void *suite_check_alloc(void *ptr)
{
	if (ptr == NULL) {
		suite_fatal("allocation", "failed");
	}
	return ptr;
}

/* Compatibility matching as described in the README of the suite. */
static bool suite_is_compatible(const char *compatibility, int release)
{
	bool valid = true;
	const char *p = compatibility;

	while (*p != '\0') {
		char op = '>';
		if (p[0] == '<' && p[1] == '=') {
			op = '<';
			p += 2;
		} else if (p[0] == '=') {
			op = '=';
			p++;
		}
		char *end;
		int version = (int) strtol(p, &end, 10);
		if (end == p || (*end != ',' && *end != '\0')) {
			suite_fatal("Invalid compatibility", compatibility);
		}
		if (op == '>') {
			valid = release >= version;
		} else if (op == '<') {
			valid = release <= version;
		} else {
			valid = release == version;
		}
		if (release <= version) {
			break;
		}
		p = *end == ',' ? end + 1 : end;
	}

	return valid;
}

static void suite_check_compatibility(void)
{
	static const struct {
		const char *compatibility;
		int release;
		bool expected;
	} checks[] = {
		{ "7", 6, false },
		{ "7", 7, true },
		{ "7", 2020, true },
		{ "<=2019", 2019, true },
		{ "<=2019", 2020, false },
		{ "6,<=2019", 4, false },
		{ "6,<=2019", 7, true },
		{ "6,<=2019", 2020, false },
		{ "=2020", 2019, false },
		{ "=2020", 2020, true },
		{ "=3,7,<=2020", 3, true },
		{ "=3,7,<=2020", 4, false },
		{ "=3,7,<=2020", 2019, true },
		{ "<=3,7", 4, false },
		{ "<=3,7", 7, true },
		{ "9999", 2020, false },
	};

	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
		if (suite_is_compatible(checks[i].compatibility, checks[i].release) != checks[i].expected) {
			suite_fatal("Compatibility check failed", checks[i].compatibility);
		}
	}
}

static jso_value *suite_get(jso_value *object, const char *key)
{
	jso_value *value;

	if (JSO_TYPE_P(object) != JSO_TYPE_OBJECT
			|| jso_object_get_by_cstr_key(JSO_OBJVAL_P(object), key, strlen(key), &value)
					== JSO_FAILURE) {
		return NULL;
	}
	return value;
}

static jso_value *suite_require(jso_value *object, const char *key, const char *file)
{
	jso_value *value = suite_get(object, key);
	if (value == NULL) {
		suite_fatal(file, key);
	}
	return value;
}

/* Format is an annotation in jso so the tests that assert it do not apply. */
static bool suite_has_unsupported_tag(jso_value *group)
{
	jso_value *tags = suite_get(group, "tags"), *tag;

	if (tags != NULL) {
		JSO_ARRAY_FOREACH(JSO_ARRVAL_P(tags), tag)
		{
			if (jso_string_equals_to_cstr(JSO_STR_P(tag), "format-assertion")) {
				return true;
			}
		}
		JSO_ARRAY_FOREACH_END;
	}
	return false;
}

static void suite_add(int draft, const char *file, jso_value *group, jso_value *test)
{
	if (suite_case_count == suite_case_capacity) {
		suite_case_capacity = suite_case_capacity ? suite_case_capacity * 2 : 1024;
		suite_cases = suite_check_alloc(
				realloc(suite_cases, suite_case_capacity * sizeof(*suite_cases)));
	}
	suite_case *item = &suite_cases[suite_case_count++];
	memset(item, 0, sizeof(*item));
	item->draft = draft;
	item->schema = suite_require(group, "schema", file);
	item->data = suite_require(test, "data", file);
	item->valid = JSO_IVAL_P(suite_require(test, "valid", file));
	if (asprintf(&item->key, "%s\t%s\t%s", file,
				JSO_SVAL_P(suite_require(group, "description", file)),
				JSO_SVAL_P(suite_require(test, "description", file)))
			< 0) {
		suite_fatal("allocation", "failed");
	}
	for (char *c = item->key; *c != '\0'; c++) {
		if (*c == '\n') {
			*c = ' ';
		}
	}
}

static jso_value *suite_read(const char *dir, const char *file)
{
	char *path;
	if (asprintf(&path, "%s/%s", dir, file) < 0) {
		suite_fatal("allocation", "failed");
	}

	FILE *handle = fopen(path, "rb");
	if (handle == NULL) {
		suite_fatal("Cannot open", path);
	}
	fseek(handle, 0, SEEK_END);
	long size = ftell(handle);
	rewind(handle);
	char *text = suite_check_alloc(malloc(size + 1));
	if (fread(text, 1, size, handle) != (size_t) size) {
		suite_fatal("Cannot read", path);
	}
	text[size] = '\0';
	fclose(handle);

	jso_parser_options options;
	jso_parser_options_init(&options);
	jso_value *value = suite_check_alloc(malloc(sizeof(*value)));
	if (jso_parse_cstr(text, size, &options, value) == JSO_FAILURE) {
		suite_fatal("Cannot parse", path);
	}
	free(text);
	free(path);

	return value;
}

static int suite_filter(const struct dirent *entry)
{
	size_t len = strlen(entry->d_name);
	return len > 5 && strcmp(entry->d_name + len - 5, ".json") == 0;
}

static void suite_load(const char *dir)
{
	struct dirent **entries;
	int count = scandir(dir, &entries, suite_filter, alphasort);
	if (count <= 0) {
		suite_fatal("No test found in", dir);
	}
	for (int i = 0; i < count; i++) {
		const char *file = entries[i]->d_name;
		jso_value *root = suite_read(dir, file), *group, *test;
		suite_roots = suite_check_alloc(
				realloc(suite_roots, (suite_root_count + 1) * sizeof(*suite_roots)));
		suite_roots[suite_root_count++] = root;
		JSO_ARRAY_FOREACH(JSO_ARRVAL_P(suite_require(root, "tests", file)), group)
		{
			jso_value *compatibility = suite_get(group, "compatibility");
			jso_array *tests = JSO_ARRVAL_P(suite_require(group, "tests", file));
			for (int draft = 0; draft < SUITE_DRAFT_COUNT; draft++) {
				if (compatibility != NULL
						&& !suite_is_compatible((const char *) JSO_SVAL_P(compatibility),
								suite_drafts[draft].release)) {
					continue;
				}
				if (suite_has_unsupported_tag(group)) {
					suite_skipped_tags += JSO_ARRAY_LEN(tests);
					continue;
				}
				JSO_ARRAY_FOREACH(tests, test)
				{
					suite_add(draft, file, group, test);
				}
				JSO_ARRAY_FOREACH_END;
			}
		}
		JSO_ARRAY_FOREACH_END;
		free(entries[i]);
	}
	free(entries);
}

static int suite_compare(const void *a, const void *b)
{
	const suite_case *left = a, *right = b;
	return left->draft != right->draft ? left->draft - right->draft : strcmp(left->key, right->key);
}

static void suite_sort(void)
{
	qsort(suite_cases, suite_case_count, sizeof(*suite_cases), suite_compare);
	for (size_t i = 1; i < suite_case_count; i++) {
		if (suite_compare(&suite_cases[i - 1], &suite_cases[i]) == 0) {
			suite_fatal("Test name is not unique", suite_cases[i].key);
		}
	}
}

/* Encode the value to text. The result is NULL if parsing of the text does not give the value. */
static char *suite_encode(jso_value *value, size_t *len)
{
	jso_encoder_options encoder_options = { .max_depth = JSO_ENCODER_DEPTH_UNLIMITED };
	jso_parser_options parser_options;
	jso_value copy;

	char *text = NULL;
	FILE *stream = suite_check_alloc(open_memstream(&text, len));
	jso_io *io = suite_check_alloc(jso_io_file_open_stream(stream));
	jso_rc rc = jso_encode(value, io, &encoder_options);
	if (JSO_IO_FREE(io) == JSO_FAILURE || rc == JSO_FAILURE) {
		free(text);
		return NULL;
	}

	jso_parser_options_init(&parser_options);
	JSO_VALUE_SET_NULL(copy);
	rc = jso_parse_cstr(text, *len, &parser_options, &copy);
	bool equal = rc == JSO_SUCCESS && jso_value_equals(value, &copy);
	jso_value_clear(&copy);
	if (!equal) {
		free(text);
		return NULL;
	}

	return text;
}

/* Check that the parsing failed on a validation error. */
static bool suite_is_validation_error(jso_value *result)
{
	if (jso_value_get_error_type(result) != JSO_ERROR_SCHEMA || JSO_ESCHEMAE_P(result) == NULL) {
		return false;
	}
	jso_schema_error_type type = JSO_ESCHEMAE_P(result)->type;
	return type == JSO_SCHEMA_ERROR_VALIDATION_KEYWORD
			|| type == JSO_SCHEMA_ERROR_VALIDATION_COMPOSITION
			|| type == JSO_SCHEMA_ERROR_VALIDATION_TYPE
			|| type == JSO_SCHEMA_ERROR_VALIDATION_FALSE;
}

static suite_outcome suite_check_case(suite_case *item, jso_schema *schema)
{
	jso_schema_options schema_options;
	jso_schema_options_init(&schema_options);
	schema_options.default_version = suite_drafts[item->draft].version;
	if (jso_schema_parse_ex(schema, item->schema, &schema_options) == JSO_FAILURE) {
		return SUITE_SCHEMA;
	}

	/* validation of the parsed value */
	jso_schema_validation_result expected
			= item->valid ? JSO_SCHEMA_VALIDATION_VALID : JSO_SCHEMA_VALIDATION_INVALID;
	if (jso_schema_validate(schema, item->data) != expected) {
		return SUITE_WRONG;
	}

	/* validation during parsing */
	size_t len;
	char *text = suite_encode(item->data, &len);
	if (text == NULL) {
		return SUITE_NOT_STREAMED;
	}
	jso_value result;
	jso_parser_options parser_options;
	jso_parser_options_init(&parser_options);
	parser_options.schema = schema;
	JSO_VALUE_SET_NULL(result);
	jso_rc rc = jso_parse_cstr(text, len, &parser_options, &result);
	bool ok = item->valid ? rc == JSO_SUCCESS
						  : rc == JSO_FAILURE && suite_is_validation_error(&result);
	jso_value_clear(&result);
	free(text);

	return ok ? SUITE_OK : SUITE_WRONG;
}

static suite_outcome suite_run_case(suite_case *item)
{
	jso_schema schema;
	jso_schema_init(&schema);
	suite_outcome outcome = suite_check_case(item, &schema);
	jso_schema_clear(&schema);
	return outcome;
}

static pid_t suite_start(suite_case *item, bool verbose)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid < 0) {
		suite_fatal("fork", strerror(errno));
	}
	if (pid == 0) {
		if (!verbose) {
			int fd = open("/dev/null", O_WRONLY);
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
		}
#ifdef __linux__
		/* no core dump for expected crashes */
		prctl(PR_SET_DUMPABLE, 0);
#endif
		struct rlimit limit = { SUITE_CPU_SECONDS, SUITE_CPU_SECONDS + 1 };
		if (setrlimit(RLIMIT_CPU, &limit) != 0) {
			_exit(1);
		}
		signal(SIGXCPU, SIG_DFL);
		signal(SIGALRM, SIG_DFL);
		alarm(SUITE_TIMEOUT_SECONDS);
		/* exit runs the leak check of LeakSanitizer */
		exit(SUITE_EXIT_BASE + suite_run_case(item));
	}
	return pid;
}

static suite_outcome suite_status_to_outcome(int status)
{
	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		return sig == SIGALRM || sig == SIGXCPU ? SUITE_TIMEOUT : SUITE_CRASH;
	}
	int code = WEXITSTATUS(status) - SUITE_EXIT_BASE;
	return code >= SUITE_OK && code <= SUITE_NOT_STREAMED ? (suite_outcome) code : SUITE_CRASH;
}

static void suite_run(bool verbose)
{
	struct {
		pid_t pid;
		suite_case *item;
	} jobs[SUITE_MAX_JOBS] = { 0 };
	long max_jobs = sysconf(_SC_NPROCESSORS_ONLN);
	if (max_jobs < 1) {
		max_jobs = 1;
	} else if (max_jobs > SUITE_MAX_JOBS) {
		max_jobs = SUITE_MAX_JOBS;
	}

	size_t next = 0;
	int running = 0;
	while (next < suite_case_count || running > 0) {
		for (int i = 0; i < max_jobs && next < suite_case_count; i++) {
			if (jobs[i].pid == 0) {
				jobs[i].item = &suite_cases[next++];
				jobs[i].pid = suite_start(jobs[i].item, verbose);
				running++;
			}
		}
		int status;
		pid_t pid = waitpid(-1, &status, 0);
		if (pid < 0) {
			suite_fatal("waitpid", strerror(errno));
		}
		for (int i = 0; i < max_jobs; i++) {
			if (jobs[i].pid == pid) {
				jobs[i].item->outcome = suite_status_to_outcome(status);
				jobs[i].pid = 0;
				running--;
			}
		}
	}
}

static FILE *suite_open_list(const char *base, int draft, const char *mode)
{
	char path[4096];
	snprintf(path, sizeof(path), "%s/known-failures/%s.txt", base, suite_drafts[draft].name);
	return fopen(path, mode);
}

static suite_outcome suite_name_to_outcome(const char *name)
{
	for (int outcome = SUITE_WRONG; outcome <= SUITE_TIMEOUT; outcome++) {
		if (strcmp(name, suite_outcome_names[outcome]) == 0) {
			return (suite_outcome) outcome;
		}
	}
	suite_fatal("Invalid outcome in list", name);
	return SUITE_OK;
}

/* A crash and a timeout are not distinguished as it depends on the build. */
static bool suite_is_expected(suite_case *item)
{
	if (item->known >= SUITE_CRASH) {
		return item->outcome >= SUITE_CRASH;
	}
	return item->outcome == item->known;
}

/* Mark listed tests. The return value is the number of lines that do not name any test. */
static int suite_read_lists(const char *base)
{
	int unknown = 0;
	for (int draft = 0; draft < SUITE_DRAFT_COUNT; draft++) {
		FILE *handle = suite_open_list(base, draft, "r");
		if (handle == NULL) {
			continue;
		}
		char *line = NULL;
		size_t capacity = 0;
		ssize_t len;
		while ((len = getline(&line, &capacity, handle)) > 0) {
			if (line[len - 1] == '\n') {
				line[len - 1] = '\0';
			}
			char *key = strchr(line, '\t');
			if (key != NULL) {
				*key = '\0';
			}
			suite_case wanted = { .draft = draft, .key = key == NULL ? line : key + 1 };
			suite_case *item = bsearch(
					&wanted, suite_cases, suite_case_count, sizeof(*suite_cases), suite_compare);
			if (item == NULL) {
				printf("NOT IN SUITE\t%s\t%s\n", suite_drafts[draft].name, wanted.key);
				unknown++;
			} else {
				item->known = suite_name_to_outcome(line);
			}
		}
		free(line);
		fclose(handle);
	}
	return unknown;
}

static void suite_write_lists(const char *base)
{
	for (int draft = 0; draft < SUITE_DRAFT_COUNT; draft++) {
		FILE *handle = suite_open_list(base, draft, "w");
		if (handle == NULL) {
			suite_fatal("Cannot write list", suite_drafts[draft].name);
		}
		for (size_t i = 0; i < suite_case_count; i++) {
			if (suite_cases[i].draft == draft && suite_cases[i].outcome != SUITE_OK) {
				fprintf(handle, "%s\t%s\n", suite_outcome_names[suite_cases[i].outcome],
						suite_cases[i].key);
			}
		}
		fclose(handle);
	}
}

int main(int argc, char **argv)
{
	bool update = false, verbose = false;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--update") == 0) {
			update = true;
		} else if (strcmp(argv[i], "--verbose") == 0) {
			verbose = true;
		} else {
			suite_fatal("Unknown option", argv[i]);
		}
	}

	const char *base = getenv("JSO_SUITE_DIR");
	if (base == NULL) {
		base = ".";
	}
	char dir[4096];
	snprintf(dir, sizeof(dir), "%s/JSON-Schema-Test-Suite/validation/tests", base);
	if (access(dir, R_OK) != 0) {
		printf("%s is missing, run git submodule update --init\n", dir);
		return SUITE_EXIT_SKIP;
	}

	suite_check_compatibility();
	suite_load(dir);
	suite_sort();
	int errors = update ? 0 : suite_read_lists(base);
	suite_run(verbose);

	int counts[SUITE_DRAFT_COUNT][SUITE_TIMEOUT + 1] = { 0 };
	for (size_t i = 0; i < suite_case_count; i++) {
		suite_case *item = &suite_cases[i];
		counts[item->draft][item->outcome]++;
		if (!update && !suite_is_expected(item)) {
			printf("%s\t%s\t%s\t%s\n",
					item->outcome == SUITE_OK         ? "UNEXPECTED PASS"
							: item->known == SUITE_OK ? "NEW FAILURE"
													  : "CHANGED FAILURE",
					suite_drafts[item->draft].name, suite_outcome_names[item->outcome], item->key);
			errors++;
		}
	}
	if (update) {
		suite_write_lists(base);
	}

	printf("%-14s %6s %6s %6s %6s %8s %6s %7s\n", "draft", "total", "ok", "wrong", "schema",
			"nostream", "crash", "timeout");
	for (int draft = 0; draft < SUITE_DRAFT_COUNT; draft++) {
		int total = 0;
		for (int outcome = 0; outcome <= SUITE_TIMEOUT; outcome++) {
			total += counts[draft][outcome];
		}
		printf("%-14s %6d %6d %6d %6d %8d %6d %7d\n", suite_drafts[draft].name, total,
				counts[draft][SUITE_OK], counts[draft][SUITE_WRONG], counts[draft][SUITE_SCHEMA],
				counts[draft][SUITE_NOT_STREAMED], counts[draft][SUITE_CRASH],
				counts[draft][SUITE_TIMEOUT]);
	}
	printf("Not run because of tags: %d\n", suite_skipped_tags);

	for (size_t i = 0; i < suite_case_count; i++) {
		free(suite_cases[i].key);
	}
	free(suite_cases);
	for (size_t i = 0; i < suite_root_count; i++) {
		jso_value_clear(suite_roots[i]);
		free(suite_roots[i]);
	}
	free(suite_roots);

	return errors > 0 ? 1 : 0;
}
