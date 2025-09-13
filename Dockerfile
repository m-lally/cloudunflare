# completedns.com
# Input your email and password on CompleteDNS_Login variable in cloudunflare.bash
# docker build -t cloudunflare-server . && docker run --rm cloudunflare-server
# docker build -t cloudunflare-server . && docker run -it --rm cloudunflare-server

# see gh repo clone greycatz/CloudUnflare
# completedns - user: 
# completedns - pass: 
    
FROM debian:bookworm-slim

# Update package list and install required packages
RUN apt-get update && apt-get install -y \
    curl \
    dnsutils \
    whois \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Clone the CloudUnflare repository
RUN git clone https://github.com/greycatz/CloudUnflare.git

# Set working directory to the cloned repository
WORKDIR /app/CloudUnflare

# Make the bash script executable (assuming the main script is named appropriately)
RUN find . -name "*.sh" -type f -exec chmod +x {} \;

# Keep container running
CMD ["tail", "-f", "/dev/null"]
