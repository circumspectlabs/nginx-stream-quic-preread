/*
 * A UDP datagram collector for the e2e forwarding test: binds a port,
 * receives up to a given number of datagrams and writes each to its
 * own file, preserving datagram boundaries, so the test can compare
 * what reached the upstream with what was sent.
 *
 *     cc -O2 -o udp_collect tests/tools/udp_collect.c
 *     ./udp_collect <port> <count> <file_prefix>
 *
 * Exits 0 after receiving all datagrams, 3 on the timeout with fewer.
 */

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t timed_out;

static void
on_alarm (int sig) {
	(void)sig;
	timed_out = 1;
}

int
main (int argc, char **argv) {
	struct sockaddr_in sa;
	unsigned char buf[65535];
	char name[512];
	FILE *f;
	ssize_t n;
	int fd, port, count, i;

	if (argc != 4) {
		fprintf (stderr, "usage: %s <port> <count> <file_prefix>\n", argv[0]);
		return 2;
	}

	port = atoi (argv[1]);
	count = atoi (argv[2]);

	fd = socket (AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror ("socket");
		return 1;
	}

	memset (&sa, 0, sizeof (sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	sa.sin_port = htons (port);

	if (bind (fd, (struct sockaddr *)&sa, sizeof (sa)) < 0) {
		perror ("bind");
		return 1;
	}

	signal (SIGALRM, on_alarm);
	alarm (30);

	for (i = 1; i <= count; i++) {
		do {
			n = recvfrom (fd, buf, sizeof (buf), 0, NULL, NULL);
		} while (n < 0 && !timed_out);

		if (n < 0) {
			fprintf (stderr, "timeout: received %d of %d\n", i - 1, count);
			return 3;
		}

		snprintf (name, sizeof (name), "%s%d", argv[3], i);
		f = fopen (name, "wb");
		if (f == NULL) {
			perror ("fopen");
			return 1;
		}

		fwrite (buf, 1, n, f);
		fclose (f);
		printf ("received %zd bytes as %s\n", n, name);
		fflush (stdout);
	}

	alarm (0);

	return 0;
}
