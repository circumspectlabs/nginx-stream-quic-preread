/*
 * UDP datagram capture, a development aid for regenerating the unit
 * test fixtures.  Binds a UDP port on the loopback and saves the
 * first datagrams to files, preserving datagram boundaries.
 *
 *     cc -O2 -o capture tests/tools/capture.c
 *     ./capture <port> <prefix> <count>
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	struct sockaddr_in sa;
	unsigned char buf[65535];
	char name[512];
	FILE *f;
	ssize_t n;
	int fd, port, count, i;

	if (argc != 4) {
		fprintf (stderr, "usage: %s <port> <prefix> <count>\n", argv[0]);
		return 2;
	}

	port = atoi (argv[1]);
	count = atoi (argv[3]);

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

	for (i = 1; i <= count; i++) {
		n = recvfrom (fd, buf, sizeof (buf), 0, NULL, NULL);
		if (n < 0) {
			perror ("recvfrom");
			return 1;
		}

		snprintf (name, sizeof (name), "%s%d.bin", argv[2], i);
		f = fopen (name, "wb");
		if (f == NULL) {
			perror ("fopen");
			return 1;
		}

		fwrite (buf, 1, n, f);
		fclose (f);
		printf ("saved %zd bytes to %s\n", n, name);
		fflush (stdout);
	}

	return 0;
}
