from rich.console import Console
from rich.table import Table

class VSCReporter:
    @staticmethod
    def display_results(findings, kev_list):
        console = Console()
        table = Table(title="VSC Discovery & KEV Correlation")
        table.add_column("IP Address", style="cyan")
        table.add_column("Detected App", style="magenta")
        table.add_column("Critical CVE (KEV)", style="red")
        table.add_column("KEV Description", style="yellow")

        kev_map = {v['cveID']: v for v in kev_list}

        for f in findings:
            for cve in f['cves']:
                kev_info = kev_map.get(cve, {})
                table.add_row(
                    f['ip'],
                    f['app'],
                    cve,
                    kev_info.get('shortDescription', 'N/A')[:50] + "..."
                )
        
        console.print(table)