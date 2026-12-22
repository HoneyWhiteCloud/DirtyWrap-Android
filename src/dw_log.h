#ifndef DW_LOG_H
#define DW_LOG_H

#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>

/* Open a new dirtywrap_<timestamp>.log in the executable's directory and
 * mirror all wrapped stdout/stderr output to both the console and the file. */
void dw_log_init(int argc, char **argv);
void dw_log_close(int exit_code);

int dw_log_printf(const char *fmt, ...);
int dw_log_fprintf(FILE *stream, const char *fmt, ...);
int dw_log_vfprintf(FILE *stream, const char *fmt, va_list ap);
int dw_log_puts(const char *s);
int dw_log_fputs(const char *s, FILE *stream);
int dw_log_fputc(int c, FILE *stream);
int dw_log_putchar(int c);
void dw_log_perror(const char *s);
size_t dw_log_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);

#ifndef DW_LOG_IMPL
#define printf dw_log_printf
#define fprintf dw_log_fprintf
#define vfprintf dw_log_vfprintf
#define puts dw_log_puts
#define fputs dw_log_fputs
#define fputc dw_log_fputc
#define putchar dw_log_putchar
#define perror dw_log_perror
#define fwrite dw_log_fwrite
#endif

#endif /* DW_LOG_H */
