using System.ComponentModel;
using Windows.UI;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Media;

namespace MullvadVpn.Views
{
    /// <summary>One line of the location list: "Automatic", a country, a city or a relay.</summary>
    public sealed class LocationRow : INotifyPropertyChanged
    {
        private static readonly Brush CountryBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x29, 0x4D, 0x73));
        private static readonly Brush CityBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x1F, 0x3A, 0x57));
        private static readonly Brush RelayBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x1C, 0x34, 0x4E));
        private static readonly Brush SelectedBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x44, 0xAD, 0x4D));
        private static readonly Brush ActiveDot = new SolidColorBrush(Color.FromArgb(0xFF, 0x44, 0xAD, 0x4D));
        private static readonly Brush InactiveDot = new SolidColorBrush(Color.FromArgb(0xFF, 0xE3, 0x40, 0x39));
        private static readonly Brush White = new SolidColorBrush(Colors.White);
        private static readonly Brush Faded = new SolidColorBrush(Color.FromArgb(0x66, 0xFF, 0xFF, 0xFF));

        private bool expanded;

        /// <summary>The location this row selects: "any", "se", "se-got", "se-got-wg-001".</summary>
        public string Location { get; set; } = "";
        public string Name { get; set; } = "";
        /// <summary>0 for a country, 1 for a city, 2 for a relay.</summary>
        public int Level { get; set; }
        /// <summary>False when none of the location's relays can be connected to.</summary>
        public bool Active { get; set; } = true;
        public bool Selected { get; set; }
        public bool HasChildren { get; set; }

        public bool Expanded
        {
            get => expanded;
            set
            {
                expanded = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Chevron)));
            }
        }

        public Brush Background => Selected ? SelectedBrush : Level == 0 ? CountryBrush : Level == 1 ? CityBrush : RelayBrush;
        public Brush Dot => Selected ? White : Active ? ActiveDot : InactiveDot;
        public Brush Foreground => Active ? White : Faded;
        public Thickness Indent => new Thickness(16 + Level * 20, 0, 0, 0);
        public Visibility ChevronVisibility => HasChildren ? Visibility.Visible : Visibility.Collapsed;
        /// <summary>Chevron up when expanded, down when not (Segoe MDL2 Assets).</summary>
        public string Chevron => expanded ? "\uE70E" : "\uE70D";

        public event PropertyChangedEventHandler PropertyChanged;
    }
}
