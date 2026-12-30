CFLAGS = -O2 -Wall -Wextra
taper-launch: src/taper_launch.c
	$(CC) $(CFLAGS) -o $@ $<
		chmod +x taper/client/svc
	chmod +x taper/client/svc
test: taper-launch
	python3 -m pytest -q tests
clean:
	rm -f taper-launch
.PHONY: test clean
