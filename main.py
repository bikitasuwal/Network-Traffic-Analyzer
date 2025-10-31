import dpkt
import socket
import geoip2.database

# -extract ips from PCAP
def extract_ips(pcap_file):
    ips = set()
    with open(pcap_file, "rb") as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data
                src = socket.inet_ntoa(ip.src)
                dst = socket.inet_ntoa(ip.dst)
                ips.add(src)
                ips.add(dst)
            except Exception:
                continue
    return list(ips)

# map IPs to locations
def get_locations(ips, geoip_db="GeoLite2-City.mmdb"):
    reader = geoip2.database.Reader(geoip_db)
    locations = []
    for ip in ips:
        try:
            response = reader.city(ip)
            locations.append({
                "ip": ip,
                "city": response.city.name,
                "country": response.country.name,
                "latitude": response.location.latitude,
                "longitude": response.location.longitude
            })
        except Exception:
            continue
    reader.close()
    return locations

# export to KML
def write_kml(locations, my_lat, my_lon, filename="output_lines.kml"):
    with open(filename, "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        f.write('<kml xmlns="http://www.opengis.net/kml/2.2">\n<Document>\n')

        # Style for red lines
        f.write("""
        <Style id="redLine">
            <LineStyle>
                <color>ff0000ff</color> <!-- Red -->
                <width>2</width>
            </LineStyle>
        </Style>
        """)

        # Mark your own location
        f.write(f"""
        <Placemark>
            <name>My Location</name>
            <Point>
                <coordinates>{my_lon},{my_lat},0</coordinates>
            </Point>
        </Placemark>
        """)

        for loc in locations:
            # Place pin for destination
            f.write(f"""
            <Placemark>
                <name>{loc['ip']} ({loc['city']}, {loc['country']})</name>
                <Point>
                    <coordinates>{loc['longitude']},{loc['latitude']},0</coordinates>
                </Point>
            </Placemark>
            """)

            # Draw red line from my location to destination
            f.write(f"""
            <Placemark>
                <styleUrl>#redLine</styleUrl>
                <LineString>
                    <coordinates>
                        {my_lon},{my_lat},0 {loc['longitude']},{loc['latitude']},0
                    </coordinates>
                </LineString>
            </Placemark>
            """)

        f.write('</Document>\n</kml>')
    print(f"[+] KML file with lines created: {filename}")

# main
if __name__ == "__main__":
    pcap_file = "packets.pcap"          # PCAP file
    geoip_db = "GeoLite2-City.mmdb"     # downloaded from MaxMind

    #location (set manually or via IP lookup)
    my_lat, my_lon = 27.7172, 85.3240   

    print("[*] Extracting IPs from PCAP...")
    ips = extract_ips(pcap_file)
    print(f"[+] Found {len(ips)} unique IPs")

    print("[*] Looking up geolocations...")
    locations = get_locations(ips, geoip_db)
    print(f"[+] Mapped {len(locations)} IPs to locations")

    print("[*] Writing KML with red lines...")
    write_kml(locations, my_lat, my_lon, "traffic_paths.kml")
