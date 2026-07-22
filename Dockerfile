# AWS Threat Hunter — workshop image. Runs 100% OFFLINE on the student's laptop.
# Everything needed for the CTF ships inside: the engine, the detection catalog,
# and the guides. The CTF dataset is unlocked in class via `bash unlock.sh`.
#
# Build:  make docker-build          (or: docker build -t ath-workshop .)
# Run:    make docker-run            (drops you into a shell with `awsth` ready)
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git make unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workshop
COPY . /workshop

# the engine has no required dependencies; install it editable so `awsth` is on PATH
RUN pip install --no-cache-dir -e .

# interactive shell: run the pipeline commands from here
CMD ["/bin/bash"]
