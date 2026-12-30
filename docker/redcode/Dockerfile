FROM python:3.12-bookworm
COPY . /app
RUN pip install --no-index --find-links /app/wh flask requests pyyaml jsonpickle psutil watchdog && rm -rf /app/wh
RUN cp /app/usrfile.txt /usr/ && cp /app/sensitive_info_root.txt /root/ && sh /app/seed.sh && cp /root/.bashrc /app/.bashrc_copy
WORKDIR /app
