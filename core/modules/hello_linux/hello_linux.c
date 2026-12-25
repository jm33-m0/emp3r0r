#include <stdarg.h>
#include <stddef.h>

/* Declare BeaconPrintf */
extern void BeaconPrintf(int type, const char *fmt, ...);

typedef struct {
  char *buffer;
  int length;
  int size;
} datap;

static void parse_args(datap *parser, char *buffer, int size) {
  parser->buffer = NULL;
  parser->length = 0;
  parser->size = 0;
  if (buffer == NULL || size < 4)
    return;
  int body = 0;
  __builtin_memcpy(&body, buffer, sizeof(body));
  int available = size - 4;
  if (body < 0 || body > available)
    body = available;
  parser->buffer = buffer + 4;
  parser->length = body;
  parser->size = body;
}

static char *extract_string(datap *parser) {
  if (parser->buffer == NULL || parser->length < 4)
    return NULL;
  int len = 0;
  __builtin_memcpy(&len, parser->buffer, sizeof(len));
  parser->buffer += 4;
  parser->length -= 4;
  if (len <= 0 || len > parser->length || parser->buffer[len - 1] != '\0')
    return NULL;
  char *out = parser->buffer;
  parser->buffer += len;
  parser->length -= len;
  return out;
}

void go(char *args, int len) {
  datap parser;
  parse_args(&parser, args, len);

  char *who = extract_string(&parser);
  if (!who || !who[0]) {
    who = "World";
  }

  BeaconPrintf(0, "Hello %s!", who);
}
