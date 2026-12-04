/*
 * A UDP load generator for the e2e tests: sends the payload datagram
 * at a fixed rate, each datagram from its own source port, so that
 * every one of them becomes a separate stream session on the target.
 *
 * The sockets are kept open until the end, so the kernel cannot
 * recycle a source port while its session is still alive.
 *
 *     cc -O2 -o udp_load tests/tools/udp_load.c
 *     ./udp_load <dst_ip> <port> <qps> <seconds> <payload_file>
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double
now (void) {
	struct timespec ts;

	clock_gettime (CLOCK_MONOTONIC, &ts);

	return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

/* sleep until an absolute CLOCK_MONOTONIC deadline */
static void
sleep_until (double deadline) {
	struct timespec ts;

	ts.tv_sec = (time_t) deadline;
	ts.tv_nsec = (long) ((deadline - (double) ts.tv_sec) * 1e9);

	while (clock_nanosleep (CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL)
	       == EINTR) {
		/* restarted on a signal, the deadline stays absolute */
	}
}

int
main (int argc, char **argv) {
	struct sockaddr_in sa;
	unsigned char payload[65535];
	FILE *f;
	double interval, next;
	int *fds;
	long total, i;
	size_t len;
	int fd, port, qps, seconds;

	if (argc != 6) {
		fprintf (stderr, "usage: %s <dst_ip> <port> <qps> <seconds> <payload_file>\n",
		         argv[0]);
		return 2;
	}

	port = atoi (argv[2]);
	qps = atoi (argv[3]);
	seconds = atoi (argv[4]);

	if (port <= 0 || qps <= 0 || seconds <= 0) {
		fprintf (stderr, "port, qps and seconds must be positive\n");
		return 2;
	}

	f = fopen (argv[5], "rb");
	if (f == NULL) {
		perror ("fopen");
		return 1;
	}

	len = fread (payload, 1, sizeof (payload), f);
	fclose (f);

	if (len == 0) {
		fprintf (stderr, "payload file is empty\n");
		return 2;
	}

	memset (&sa, 0, sizeof (sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = inet_addr (argv[1]);
	sa.sin_port = htons (port);

	total = (long) qps * seconds;
	interval = 1.0 / (double) qps;

	fds = calloc ((size_t) total, sizeof (int));
	if (fds == NULL) {
		perror ("calloc");
		return 1;
	}

	next = now () + interval;

	for (i = 0; i < total; i++) {
		sleep_until (next);
		next += interval;

		fd = socket (AF_INET, SOCK_DGRAM, 0);
		if (fd < 0) {
			perror ("socket");
			return 1;
		}

		if (sendto (fd, payload, len, 0, (struct sockaddr *) &sa,
		            sizeof (sa)) < 0) {
			perror ("sendto");
			return 1;
		}

		fds[i] = fd;
	}

	/* all datagrams are on their way; the ports can be let go now */
	for (i = 0; i < total; i++) {
		close (fds[i]);
	}

	free (fds);

	printf ("sent %ld datagrams\n", total);

	return 0;
}
